"""
Tests for /o/authorize/ under an impersonated session.

Alliance Auth 5.6 ships ``allianceauth.impersonate`` (django-hijack):
a superuser's session switches ``request.user`` to the target user and
records the impersonator in ``session["hijack_history"]``. AA blocks
every service and SSO path while that key is set so identity never
crosses into an external system; the authorize endpoint is the same
kind of bridge and must refuse to mint a code for the impersonated
user. The session key is set directly, which is exactly what
django-hijack writes, so these tests run on every supported AA line,
including the ones without the impersonation app.
"""

from typing import Any

from oauth2_provider.models import get_grant_model

from ._factories import make_app
from ._oidc_testcase import (
    AUTHORIZE_URL,
    REDIRECT_URI,
    SCOPE_OPENID,
    GrantedOIDCTestCase,
)

HIJACK_SESSION_KEY = "hijack_history"


class TestAuthorizeRefusesImpersonatedSession(GrantedOIDCTestCase):
    """The authorize gate refuses an impersonated session, GET and POST."""

    def setUp(self) -> None:
        """Log ``user1`` in as if ``user2`` were impersonating them."""
        super().setUp()
        self.client.force_login(self.user1)
        self._set_hijack_history([str(self.user2.pk)])
        _, self.skip_client_id, _ = make_app(
            owner=self.user1, pkce_required=False, skip_authorization=True
        )

    def _set_hijack_history(self, history: list[str]) -> None:
        session = self.client.session
        session[HIJACK_SESSION_KEY] = history
        session.save()

    def _params(self, client_id: str, **extra: str) -> dict[str, Any]:
        return {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": SCOPE_OPENID,
            "state": "test",
            **extra,
        }

    def test_silent_auth_on_trusted_app_issues_no_code(self) -> None:
        """
        ``skip_authorization`` + ``prompt=none`` is the zero-click path:
        without the gate it redirects to the RP with a code minted for
        the impersonated user.
        """
        resp = self.client.get(
            AUTHORIZE_URL,
            data=self._params(self.skip_client_id, prompt="none"),
        )

        self.assertEqual(403, resp.status_code)
        self.assertTemplateUsed(resp, "allianceauth_oidc/denied.html")
        self.assertEqual(0, get_grant_model().objects.count())

    def test_consent_screen_is_not_rendered(self) -> None:
        """
        Clicking "Allow" as the impersonator would record consent on
        the impersonated user's behalf, so the form is never shown.
        """
        resp = self.client.get(AUTHORIZE_URL, data=self._params(self.oauth_id))

        self.assertEqual(403, resp.status_code)
        self.assertTemplateNotUsed(resp, "allianceauth_oidc/authorize.html")

    def test_consent_post_issues_no_code(self) -> None:
        """A direct consent POST must not bypass the GET-side refusal."""
        resp = self.client.post(
            AUTHORIZE_URL, data={**self._params(self.oauth_id), "allow": True}
        )

        self.assertEqual(403, resp.status_code)
        self.assertEqual(0, get_grant_model().objects.count())

    def test_prompt_login_keeps_impersonation_session(self) -> None:
        """
        The refusal runs before ``enforce_reauth``: a ``prompt=login``
        request must not ``logout()`` the impersonator, which would end
        their impersonation session as a side effect of an RP request.
        """
        resp = self.client.get(
            AUTHORIZE_URL,
            data=self._params(self.oauth_id, prompt="login"),
        )

        self.assertEqual(403, resp.status_code)
        self.assertEqual(
            [str(self.user2.pk)], self.client.session.get(HIJACK_SESSION_KEY)
        )

    def test_refusal_is_logged_with_impersonator(self) -> None:
        """Operators need the impersonator, not only the target, in logs."""
        with self.assertLogs(
            "extensions.allianceauth_oidc.views_authorize", level="WARNING"
        ) as captured:
            self.client.get(AUTHORIZE_URL, data=self._params(self.oauth_id))

        self.assertTrue(
            any(
                "OIDC DENIED: impersonation" in line
                and f"impersonator_pk={self.user2.pk}" in line
                for line in captured.output
            ),
            captured.output,
        )

    def test_empty_history_is_not_impersonation(self) -> None:
        """
        django-hijack pops the stack on release; an empty list left in
        the session is an ordinary session and reaches the consent page.
        """
        self._set_hijack_history([])

        resp = self.client.get(AUTHORIZE_URL, data=self._params(self.oauth_id))

        self.assertAuthorizePage(resp, self.oauth_app)
