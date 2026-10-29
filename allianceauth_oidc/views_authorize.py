"""
Authorize endpoint: policy-aware ``AuthAuthorizationView``.

Split off from the original single-file ``views.py`` (kept as a thin
re-export shim). Carries the OIDC ``prompt`` / ``max_age`` reauth
gate, the cross-origin POST → GET body promotion, and the global +
per-app access policy enforcement.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from django.contrib.auth import logout
from django.contrib.auth.views import redirect_to_login
from django.http import (
    HttpRequest,
    HttpResponseBase,
    HttpResponseRedirect,
    QueryDict,
)
from django.shortcuts import render
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.utils.translation import gettext as _
from django.views.decorators.csrf import csrf_exempt
from oauth2_provider.models import get_application_model
from oauth2_provider.views.base import AuthorizationView
from typing_extensions import assert_never

from ._metrics import authorize_denied, policy_rejections
from .security import (
    DEFAULT_POLICY,
    AllowedDecision,
    AppDeny,
    GlobalDeny,
    UserLike,
)
from .utils import app_log

if TYPE_CHECKING:
    from .models import AllianceAuthApplication

logger = logging.getLogger(f"extensions.{__name__}")

# django-hijack's stack of impersonator pks, the key AA 5.6's
# ``allianceauth.impersonate.utils.SESSION_KEY`` reads. Read directly
# so the gate also holds on AA lines that ship no impersonation app.
HIJACK_SESSION_KEY = "hijack_history"


def _impersonator_pk(request: HttpRequest) -> str | None:
    """
    Return the impersonator's pk when the session is impersonated.

    An empty stack is what django-hijack leaves after a release, so it
    counts as an ordinary session.
    """
    session = getattr(request, "session", None)
    history = session.get(HIJACK_SESSION_KEY) if session is not None else None
    if not history:
        return None
    return str(history[-1])


def _max_age_expired(request: HttpRequest, user: UserLike | None) -> bool:
    """
    Return True when ``max_age`` is present and the End-User's
    authentication is older than the requested cap.

    ``max_age=0`` is the spec's "always reauthenticate" sentinel:
    any non-zero elapsed time exceeds it. Malformed values
    (non-integer or negative) parse to ``None`` and short-circuit
    to False — see :func:`enforce_reauth` for the security
    rationale (never bouncing a user to login based on an
    unparseable, attacker-controlled value).
    """
    raw = request.GET.get("max_age")
    if raw is None:
        return False
    try:
        max_age = int(raw)
    except (TypeError, ValueError):
        return False
    if max_age < 0:
        return False
    last_login = getattr(user, "last_login", None)
    if last_login is None:
        # Authenticated user without a ``last_login`` row is a
        # corner case (e.g. created-but-never-logged-in service
        # accounts); treating it as "infinitely old" matches the
        # spec's "elapsed time since last authentication" semantics
        # — the elapsed time is undefined, so any finite cap is
        # exceeded.
        return True
    elapsed = (timezone.now() - last_login).total_seconds()
    return elapsed > max_age


def _reauth_next_url(request: HttpRequest, *, strip_prompt_login: bool) -> str:
    """
    Compose the ``next`` URL used by the LOGIN_URL redirect.

    Mutates a copy of ``request.GET`` rather than the live
    QueryDict (Django guards live request data against accidental
    edits). When ``strip_prompt_login`` is True, the ``"login"``
    token is removed from the space-delimited ``prompt`` parameter;
    if it was the only value, the parameter is dropped entirely.
    The path is taken from ``request.path`` so the same builder
    works for both the GET and the (post-promotion) POST authorize
    endpoints.
    """
    query = request.GET.copy()
    if strip_prompt_login and "prompt" in query:
        # ``QueryDict.__getitem__`` is typed as ``str`` in
        # django-stubs but basedpyright reads it through the
        # untyped MultiValueDict baseline; the explicit ``str(...)``
        # cast settles the static-analyser narrowing without
        # changing runtime behaviour — a missing or empty value
        # still produces an empty token list.
        prompt_raw = str(query.get("prompt") or "")
        remaining = [p for p in prompt_raw.split() if p != "login"]
        if remaining:
            query["prompt"] = " ".join(remaining)
        else:
            del query["prompt"]
    encoded = query.urlencode()
    return f"{request.path}?{encoded}" if encoded else request.path


def enforce_reauth(
    request: HttpRequest, user: UserLike | None
) -> HttpResponseBase | None:
    """
    OIDC Core 1.0 §3.1.2.1 reauthentication gate.

    Returns an HTTP redirect to ``LOGIN_URL`` when the
    authenticated end-user must reauthenticate before the
    authorize request can proceed; returns ``None`` to let the
    normal flow continue.

    Triggers:

    * ``prompt=login`` — RP explicitly demands a fresh
      authentication event. The user is logged out and bounced to
      login with ``next`` pointing back to the authorize endpoint.
      ``prompt=login`` is stripped from the ``next`` URL so the
      post-login replay does not retrigger the gate; any other
      ``prompt`` values (e.g. ``prompt=consent``) survive the
      strip.
    * ``max_age=N`` — RP caps the acceptable age (seconds) of the
      End-User's last authentication. When
      ``now - user.last_login > N`` (or ``last_login`` is missing
      entirely), the gate behaves identically to ``prompt=login``
      except that ``max_age`` is preserved in the ``next`` URL:
      after re-auth ``last_login`` is fresh, so the next-iteration
      check passes naturally. Conformance: dropping ``max_age``
      from the replay would remove the spec-mandated requirement
      that ``auth_time`` be present in the id_token, so it MUST
      survive the round-trip.

    Malformed ``max_age`` (non-integer, negative) is ignored
    rather than treated as ``0`` — never bouncing a user to login
    based on an unparseable, attacker-controlled value.
    """
    prompt_raw = str(request.GET.get("prompt") or "")
    prompt_values = prompt_raw.split()
    prompt_login = "login" in prompt_values
    if not (prompt_login or _max_age_expired(request, user)):
        return None
    next_url = _reauth_next_url(request, strip_prompt_login=prompt_login)
    logout(request)
    return redirect_to_login(next_url)


class _ForceConsentRequired(Exception):  # noqa: N818
    """
    Sentinel raised from
    :meth:`AuthAuthorizationView.create_authorization_response`
    when ``prompt=consent`` is in the request and DOT is about to
    fast-path past the consent screen.

    OIDC Core 1.0 §3.1.2.1 mandates that ``prompt=consent`` force
    the consent prompt even when the AS would otherwise auto-approve
    (operator's ``skip_authorization=True``, or the user already
    granted consent for the requested scopes). DOT funnels both
    fast paths through ``create_authorization_response(allow=True)``;
    raising this sentinel there propagates out of DOT's
    ``except OAuthToolkitError`` (it only catches OAuthToolkit
    errors) and is caught one frame up in
    :meth:`AuthAuthorizationView.get`, which re-routes to the
    consent-form render path. No suffix ``Error`` because this is a
    control-flow signal, not an error condition — ``noqa: N818``
    silences the naming convention.
    """


@method_decorator(csrf_exempt, name="dispatch")
class AuthAuthorizationView(AuthorizationView):
    """
    OIDC authorization endpoint with global + per-app access policy.

    ``csrf_exempt`` is required to satisfy OIDC Core 1.0 §3.1.2.1
    ("Authorization Servers MUST support the use of the HTTP GET and
    POST methods at the Authorization Endpoint"): an OIDC initial
    authorize POST comes from a third-party client cross-origin, so a
    Django CSRF token is fundamentally impossible. The same-origin
    consent-form POST also flows through this view; CSRF on it is
    redundant with the OAuth ``state`` parameter and the per-client
    ``redirect_uri`` whitelist (which together rule out the
    OAuth-login-CSRF class of attacks). Major OIDC providers
    (Keycloak, Auth0, Okta) all csrf-exempt their authorize endpoints
    for the same reason.

    Anonymous-user redirect to login flows through DOT's
    ``BaseAuthorizationView`` ``LoginRequiredMixin``, which calls
    ``handle_no_permission()`` from inside ``super().dispatch()`` —
    i.e. after our POST→GET promotion has run, so the redirect's
    ``next`` parameter carries the promoted query string. Wrapping
    this view in an additional ``@login_required`` decorator would
    bypass that ordering and bind ``next`` to the original
    (param-less) POST URL, dropping all OIDC parameters across the
    login round-trip.
    """

    template_name = "allianceauth_oidc/authorize.html"

    @staticmethod
    def _promote_post_body_to_query(request: HttpRequest) -> None:
        """
        Promote a cross-origin POST authorize body to a GET-shaped
        request.

        DOT's ``AuthorizationView`` was written for the same-origin
        consent flow only — its ``post()`` runs ``AllowForm``
        validation expecting an ``allow`` field. For a cross-origin
        OIDC initial-request POST (no ``allow``, x-www-form-urlencoded
        body carrying the same parameters a GET would put in the
        query string), copy the body to ``request.GET`` and re-label
        the method so DOT's ``get`` path renders consent / redirects
        identically to the GET case.

        Synchronisation invariants (a regression in any of these
        re-introduces the previously-fixed bugs):

        * ``request.method`` *and* ``request.META["REQUEST_METHOD"]``
          must both flip to ``"GET"``. Downstream middleware
          (request-id, audit, error logging) consults ``META`` rather
          than the Python attribute, so a partial flip leaves the
          request visible as a fabricated POST that the view never
          actually executed as a POST.
        * ``QUERY_STRING`` is updated so any subsequent call to
          ``get_full_path()`` (login redirect, DOT's oauthlib URI
          extraction) reflects the promoted parameters.
        * The POST body is cleared so DOT's ``_extract_params`` (which
          feeds ``request.POST.items()`` into oauthlib as the request
          body) does not surface the same parameters twice — once in
          the URL, once in the body — which oauthlib rejects with
          ``invalid_request: duplicate parameter``.

        A POST that carries the ``allow`` field is the same-origin
        consent submit and is left untouched.
        """
        if request.method != "POST" or "allow" in request.POST:
            return
        promoted = request.POST
        request.GET = promoted
        request.META["QUERY_STRING"] = promoted.urlencode()
        request.POST = QueryDict("", mutable=False)
        request.method = "GET"
        request.META["REQUEST_METHOD"] = "GET"

    @staticmethod
    def _fold_acr_values_into_claims_query(request: HttpRequest) -> None:
        """
        Preserve an ``acr_values`` request across the code exchange.

        ``acr_values`` is an authorize-request parameter with no
        durable carrier: DOT persists only ``nonce`` and ``claims``
        on the Grant row, and its consent ``AllowForm`` round-trips
        only those same fields — so by the time the id_token is
        minted at the token endpoint the ACR request is gone and the
        ``acr=0`` fallback in ``auth_provider.py`` can never fire.
        The conformance module
        ``oidcc-ensure-request-with-acr-values-succeeds`` flags the
        result: "server SHOULD return an acr claim, but it did not"
        (OIDC Core 1.0 §15.1).

        Rewrite the query as if the client had asked via the
        spec-equivalent ``claims.id_token.acr`` voluntary member
        (OIDC §5.5.1.1 — ``null`` means "requested, no specific
        requirement"). From there DOT's own plumbing carries it the
        whole way: query → oauthlib request → hidden ``claims`` form
        field on the consent screen → ``grant.claims`` →
        ``request.claims`` at token time, where
        ``_inject_acr_fallback`` picks it up. Covers both the
        ``skip_authorization`` fast path and the consent-form POST.

        Deliberately conservative: an existing ``claims.id_token.acr``
        member (the client's own, possibly ``essential`` form) is
        never overwritten, and a malformed ``claims`` payload is left
        untouched for oauthlib to reject with its own
        ``invalid_request`` ("Malformed claims parameter").
        """
        acr_values = request.GET.get("acr_values")
        if not acr_values:
            return
        raw_claims = request.GET.get("claims")
        if raw_claims:
            try:
                claims = json.loads(raw_claims)
            except ValueError:
                return
            if not isinstance(claims, dict):
                return
        else:
            claims = {}
        id_token_member = claims.get("id_token")
        if id_token_member is None:
            id_token_member = {}
        elif not isinstance(id_token_member, dict):
            return
        if "acr" in id_token_member:
            return
        id_token_member["acr"] = None
        claims["id_token"] = id_token_member
        folded = request.GET.copy()
        folded["claims"] = json.dumps(claims)
        encoded = folded.urlencode()
        request.GET = QueryDict(encoded, mutable=False)
        request.META["QUERY_STRING"] = encoded

    def _reject_unsupported_request_object(
        self, request: HttpRequest
    ) -> HttpResponseBase | None:
        """
        OIDC Core 1.0 §6.1 / §6.2 — reject JAR parameters explicitly.

        The provider does not implement request objects (no JAR
        support in DOT). Silently ignoring ``request`` /
        ``request_uri`` — DOT's default — is a parameter-confusion
        hazard: the client believes the signed object's parameters
        (redirect_uri, state, nonce, ...) are in force while the AS
        acts on the plain query string. §6.1 says an OP that does not
        support ``request`` SHOULD return ``request_not_supported``
        (§6.2: ``request_uri_not_supported``), and the conformance
        module ``oidcc-unsigned-request-object-…-or-rejected-as-
        unsupported`` enforces exactly that choice.

        The error is delivered as an OAuth redirect **only** to a
        redirect_uri validated against the client's registered set
        (query value, falling back to the sole registered URI when
        the query omits it — mirroring DOT's ``default_redirect_uri``
        without its ``assert``). Anything unvalidatable returns
        ``None`` so the request falls through to DOT, whose own
        redirect_uri validation renders the 400 ``invalid_request``
        error page — never a redirect. That branch is conformance-
        critical: ``oidcc-ensure-request-object-with-redirect-uri``
        sends an invalid query redirect_uri and fails any server
        that redirects the rejection to a registered URI instead
        (``EnsureOPDoesNotUseDefaultRedirectUriInCaseOfInvalidRedirectUri``).
        """
        if request.GET.get("request"):
            error = "request_not_supported"
            description = "The request parameter is not supported."
        elif request.GET.get("request_uri"):
            error = "request_uri_not_supported"
            description = "The request_uri parameter is not supported."
        else:
            return None
        app = self._get_app(request)
        if app is None:
            return None
        redirect_uri = request.GET.get("redirect_uri")
        if redirect_uri:
            if not app.redirect_uri_allowed(redirect_uri):
                return None
        else:
            registered = (app.redirect_uris or "").split()
            if len(registered) != 1:
                return None
            redirect_uri = registered[0]
        logger.info(
            "OIDC REJECTED: %s client_id=%s redirect_uri=%s",
            error,
            app.client_id,
            redirect_uri,
        )
        params = [("error", error), ("error_description", description)]
        state = request.GET.get("state")
        if state:
            params.append(("state", state))
        separator = "&" if urlsplit(redirect_uri).query else "?"
        return HttpResponseRedirect(
            f"{redirect_uri}{separator}{urlencode(params)}"
        )

    def _reject_impersonated_session(
        self, request: HttpRequest, user: UserLike | None
    ) -> HttpResponseBase | None:
        """
        Refuse an impersonated session with the 403 denied page.

        A code minted here would carry the impersonated user's identity
        into the RP and outlive the impersonation via the refresh token;
        AA blocks its own services and SSO during impersonation for the
        same reason. Returns ``None`` for an ordinary session.
        """
        impersonator_pk = _impersonator_pk(request)
        if impersonator_pk is None:
            return None
        self._record_denial(reason="impersonation")
        logger.warning(
            "OIDC DENIED: impersonation user=%s impersonator_pk=%s path=%s method=%s",  # noqa: E501
            user,
            impersonator_pk,
            getattr(request, "path", None),
            getattr(request, "method", None),
        )
        return self._access_denied_response(
            request,
            username=str(user),
            error_message=_(
                "Authorization is not available while impersonating"
            ),
        )

    def _get_app(self, request: HttpRequest) -> AllianceAuthApplication | None:
        """
        Retrieve the active OAuth2 Application by ``client_id``.

        Disabled applications (``active=False``) intentionally return None so
        the policy gate doesn't render their name into the 403 page; DOT's
        ``AuthorizationView`` then handles the missing-client_id case with
        its generic error response. This keeps the per-tenant denial reason
        consistent regardless of whether the app exists, is disabled, or
        the user simply lacks access.

        Returns the concrete ``AllianceAuthApplication`` rather than DOT's
        ``AbstractApplication`` so the caller's static checks see
        ``debug_mode`` / ``states`` / ``groups`` (and so the app
        satisfies the ``AppLike`` Protocol used by the policy).

        Args:
            request (HttpRequest): The user's HTTP request.

        Returns:
            AllianceAuthApplication | None: Active application, or None.
        """
        client_id = request.GET.get("client_id") or request.POST.get(
            "client_id"
        )
        if not client_id:
            return None
        # prefetch states/groups: AccessPolicy._check_app materialises both
        # via ``list(...)``, which hits the prefetch cache (zero queries)
        # instead of two ``exists()`` round-trips per manager.
        return (
            get_application_model()
            .objects.filter(client_id=client_id, active=True)
            .prefetch_related("states", "groups")
            .first()
        )

    def _access_denied_response(
        self,
        request: HttpRequest,
        *,
        username: str,
        error_message: str,
        app_name: str | None = None,
    ) -> HttpResponseBase:
        """
        Render the 403 denied page.

        Values are passed to the template as separate context keys so the
        template can format them under Django's auto-escape — no f-string
        composition in Python keeps `app_name` (admin-controlled) from
        becoming an XSS vector if a future template change introduces a
        ``|safe`` filter.
        """
        return render(
            request,
            "allianceauth_oidc/denied.html",
            context={
                "username": username,
                "app_name": app_name,
                "error_code": f"(403 - {error_message})",
            },
            status=403,
        )

    def create_authorization_response(
        self,
        request: Any,
        scopes: Any,
        credentials: Any,
        allow: Any = True,
    ) -> Any:
        """
        Pre-empt DOT's auto-approval on ``prompt=consent`` requests.

        Both DOT auto-approve paths (``skip_authorization=True`` and
        ``approval_prompt=auto`` + existing-token shortcut) funnel
        through this method on the way to redirecting back to the
        RP with a freshly minted code. We intercept on GET — i.e.
        the initial authorize request, before the consent form has
        been shown — and raise :class:`_ForceConsentRequired` so
        :meth:`get` can re-route to the consent template. Sentinel
        does NOT fire on POST (the user clicking "Allow" on the
        consent form), so the post-consent flow still issues a
        code normally.
        """
        prompts = str(self.request.GET.get("prompt") or "").split()
        if "consent" in prompts and self.request.method == "GET":
            raise _ForceConsentRequired()
        return super().create_authorization_response(
            request, scopes, credentials, allow
        )

    def dispatch(
        self, request: HttpRequest, *args: Any, **kwargs: Any
    ) -> HttpResponseBase:
        """
        Outer wrapper applying defence-in-depth security headers.

        Every response leaving this view — consent screen, denied
        page, reauth bounce, even DOT's downstream code redirect —
        carries ``X-Frame-Options: DENY`` and a
        ``frame-ancestors 'none'`` CSP directive. OIDC §16.16
        mandates clickjacking protection on the consent screen;
        applying it uniformly at the dispatch boundary closes the
        bypass where one of the inner return paths skipped the
        header. ``django.middleware.clickjacking.XFrameOptionsMiddleware``
        is a deploy-time middleware that operators may not have
        wired — this is the belt-and-suspenders fallback.

        ``_dispatch_inner`` is the previous body of ``dispatch`` —
        the policy / reauth / decision-render flow remains
        unchanged; only the response-tail is decorated.
        """
        response = self._dispatch_inner(request, *args, **kwargs)
        return self._apply_clickjacking_headers(response)

    @staticmethod
    def _record_denial(*, reason: str) -> None:
        """
        Emit the dual counter pair for a denied authorize request.

        ``authorize_denied`` is the legacy authorize-only counter;
        ``policy_rejections`` is the cross-stage view that survives
        the dashboards migration. The two counters intentionally
        double-emit at this stage so operators can switch over
        without a flag-day cutover — see ``_metrics`` for the
        deprecation envelope.
        """
        authorize_denied.labels(reason=reason).inc()
        policy_rejections.labels(stage="authorize", reason=reason).inc()

    @staticmethod
    def _apply_clickjacking_headers(
        response: HttpResponseBase,
    ) -> HttpResponseBase:
        """
        Pin OIDC §16.16 clickjacking defences on the outgoing response.

        Two headers, both belt-and-suspenders:

        * ``X-Frame-Options: DENY`` — the legacy header still
          honoured by every shipping browser. Set via
          ``setdefault``-equivalent: do not overwrite an
          operator-configured value (some deployments use
          ``SAMEORIGIN`` to embed the consent screen in a
          first-party shell).
        * ``Content-Security-Policy: frame-ancestors 'none'`` — the
          modern equivalent; takes precedence over XFO on browsers
          that support CSP. Appended to any existing CSP rather
          than overwriting it (a future per-app CSP customisation
          stays composable).

        Both writes are no-ops when the equivalent value is already
        present, which means the headers can be safely emitted from
        an inner return path AND from this outer wrapper without
        double-applying.
        """
        if "X-Frame-Options" not in response:
            response["X-Frame-Options"] = "DENY"
        existing_csp = response.get("Content-Security-Policy", "")
        if "frame-ancestors" not in existing_csp.lower():
            directive = "frame-ancestors 'none'"
            response["Content-Security-Policy"] = (
                f"{existing_csp}; {directive}" if existing_csp else directive
            )
        return response

    def _dispatch_inner(
        self, request: HttpRequest, *args: Any, **kwargs: Any
    ) -> HttpResponseBase:
        """
        Pre-dispatch pipeline for the authorize endpoint.

        Runs in this order, GET or POST:

        1. Promote POST form fields to the query string so DOT's
           ``AuthorizationView`` sees them. OIDC Core 1.0 §3.1.2.1
           mandates POST support; DOT only reads ``request.GET``.
        2. Anonymous short-circuit — fall through to
           ``LoginRequiredMixin`` so an unauthenticated request lands
           on ``LOGIN_URL`` instead of the policy-denied page.
        3. Impersonation refusal - an impersonated session (django-hijack
           ``hijack_history``) gets the denied page, never a code.
        4. JAR rejection (``request`` / ``request_uri``) — OIDC Core
           1.0 §6.1 / §6.2 ``request_not_supported``. After the
           anonymous short-circuit (the conformance suite's browser
           must reach the login form first) and before
           ``enforce_reauth`` (the request is rejected regardless, so
           never ``logout()`` an existing session on its account).
        5. ``enforce_reauth`` — OIDC Core 1.0 §3.1.2.1
           ``prompt=login`` / ``max_age`` handling.
        6. Access policy gate (``AccessPolicy.decide``) on every
           authenticated request, GET or POST. Centralising the gate
           here closes the POST-bypass that arises if the check lives
           in ``get()``/``post()`` separately.
        """
        # OIDC Core 1.0 §3.1.2.1 mandates POST support at the
        # authorize endpoint. The promotion logic is extracted to a
        # static method so it is unit-testable in isolation (see
        # ``tests/test_authorize.py::TestAuthAuthorizationViewPromotion``).
        self._promote_post_body_to_query(request)

        # After promotion so the cross-origin POST initial request is
        # covered too; before the anonymous short-circuit so the
        # login ``next`` URL already carries the folded claims.
        # Idempotent — a second pass (post-login re-entry) sees the
        # ``acr`` member and returns unchanged.
        self._fold_acr_values_into_claims_query(request)

        # Anonymous users go straight to ``super().dispatch()`` so
        # DOT's ``LoginRequiredMixin`` redirects them to ``LOGIN_URL``
        # with ``next`` carrying the (now promoted) query string. The
        # access policy is meaningless for an unauthenticated request
        # — running it would surface ``DenyReason.GLOBAL`` (the
        # global ``access_oidc`` permission gate) and render the 403
        # denied page instead of letting the user log in.
        user: UserLike | None = getattr(request, "user", None)
        if not getattr(user, "is_authenticated", False):
            return super().dispatch(request, *args, **kwargs)

        # Both before ``enforce_reauth``: a request refused anyway must
        # never ``logout()`` the session (for an impersonated one that
        # would end the impersonation as a side effect).
        rejection = self._reject_impersonated_session(request, user)
        if rejection is None:
            rejection = self._reject_unsupported_request_object(request)
        if rejection is not None:
            return rejection

        # OIDC Core 1.0 §3.1.2.1 ``prompt=login`` / ``max_age``
        # enforcement. Force re-authentication when the client
        # requested it, regardless of the existing session — runs
        # AFTER ``_promote_post_body_to_query`` so the next-URL we
        # build off ``request.GET`` reflects the canonical OIDC
        # parameters even on the cross-origin POST initial path.
        reauth_response = enforce_reauth(request, user)
        if reauth_response is not None:
            return reauth_response

        app = self._get_app(request)
        decision = DEFAULT_POLICY.decide(user, app)

        # Discriminated union via ``match``: each ``case`` narrows the
        # union to one variant; ``case _`` with ``assert_never`` makes a
        # future fourth variant a type-check error rather than a silent
        # fall-through. ``decision.app`` collapses from
        # ``AppLike | None`` to ``AppLike`` on the ``AppDeny`` branch
        # via the same narrowing, with no runtime ``assert`` required.
        match decision:
            case AllowedDecision():
                app_log(
                    logger,
                    decision.app,
                    "OIDC ALLOWED: user=%s app=%s path=%s method=%s",
                    user,
                    decision.app,
                    getattr(request, "path", None),
                    getattr(request, "method", None),
                )
                return super().dispatch(request, *args, **kwargs)

            case GlobalDeny():
                self._record_denial(reason="global")
                logger.warning(
                    "OIDC DENIED: global access user=%s path=%s method=%s",
                    user,
                    getattr(request, "path", None),
                    getattr(request, "method", None),
                )
                return self._access_denied_response(
                    request,
                    username=str(user),
                    error_message=_("User not allowed global OIDC access"),
                )

            case AppDeny():
                self._record_denial(reason="app")
                denied_app = decision.app  # AppLike (non-None)
                logger.warning(
                    "OIDC DENIED: app restrictions user=%s app=%s client_id=%s path=%s method=%s",  # noqa: E501
                    user,
                    denied_app,
                    getattr(denied_app, "client_id", None),
                    getattr(request, "path", None),
                    getattr(request, "method", None),
                )
                return self._access_denied_response(
                    request,
                    username=str(user),
                    app_name=str(denied_app),
                    error_message=_("User not allowed for this application"),
                )

            case _:
                assert_never(decision)

    def handle_no_permission(self) -> HttpResponseBase:
        """
        Force ``login_required`` for anonymous ``prompt=none`` requests.

        ``LoginRequiredMixin`` invokes ``handle_no_permission`` only for
        unauthenticated callers, so every request reaching this method
        has no End-User session. OIDC Core 1.0 §3.1.2.6 mandates that
        such a ``prompt=none`` request return ``error=login_required``.

        DOT 3.4's implementation resolves a safe (registered)
        ``redirect_uri`` by running
        ``validate_authorization_request`` first, which drives
        oauthlib's silent gate: ``validate_silent_login`` (ours returns
        True) then ``validate_silent_authorization`` (ours fails closed
        for non-trusted clients) — the latter raises ``ConsentRequired``,
        which DOT surfaces as ``error=consent_required``, masking the
        ``login_required`` the unauthenticated caller must receive. The
        validators cannot distinguish the anonymous case (oauthlib never
        receives ``request.user``), but this method can: it is the
        anonymous branch by construction. Rewriting a ``consent_required``
        outcome to ``login_required`` here is therefore spec-correct and
        cannot suppress a legitimate consent prompt (an authenticated
        user never reaches this method).
        """
        # ``handle_no_permission`` always returns a response (Django's
        # ``AccessMixin`` redirects or raises; it never returns None) —
        # the stub's Optional return is narrowed away here.
        response = cast("HttpResponseBase", super().handle_no_permission())
        prompt = set(str(self.request.GET.get("prompt") or "").split())
        if "none" not in prompt:
            return response
        location = response.get("Location")
        if not location or "error=consent_required" not in location:
            return response
        # Rewrite on the parsed query, not the raw string: DOT builds
        # the Location as ``redirect_uri + separator + urlencode(...)``,
        # so a registered redirect_uri whose own query contains the
        # literal ``error=consent_required`` would divert a substring
        # replace onto the redirect_uri's copy and leave the appended
        # (real) error parameter untouched. Every matching pair is
        # rewritten deliberately: an anonymous ``prompt=none`` response
        # must never carry ``consent_required``, wherever the pair
        # sits. Percent-encoding of other values is normalised by the
        # round-trip; RFC 3986 §2.1 treats the forms as equivalent.
        scheme, netloc, path, query, fragment = urlsplit(location)
        pairs = []
        for key, value in parse_qsl(query, keep_blank_values=True):
            rewritten = (
                "login_required"
                if key == "error" and value == "consent_required"
                else value
            )
            pairs.append((key, rewritten))
        response["Location"] = urlunsplit(
            (scheme, netloc, path, urlencode(pairs), fragment)
        )
        return response

    def get(
        self, request: HttpRequest, *args: Any, **kwargs: Any
    ) -> HttpResponseBase:
        """
        Catch :class:`_ForceConsentRequired` raised by our
        ``create_authorization_response`` override and re-route to
        the consent form.

        DOT's ``AuthorizationView.get`` populates ``self.oauth2_data``
        (the kwargs dict consumed by the consent template) BEFORE
        invoking ``create_authorization_response``, so by the time
        the sentinel propagates back here every piece of context the
        render needs is already attached to ``self``. We simply
        bypass DOT's redirect path and render the consent template
        with the saved kwargs.
        """
        try:
            return super().get(request, *args, **kwargs)
        except _ForceConsentRequired:
            return self.render_to_response(
                self.get_context_data(**self.oauth2_data)
            )
