"""Sign in with Google or Microsoft (Streamlit's built-in OpenID Connect login).

Set up in .streamlit/secrets.toml (see docs/SSO.md). Only people whose
verified email an Admin has linked to an active FraudShield account get in;
signing in never creates accounts or gives anyone a role.
"""

import streamlit as st

from app.services.auth import AuthUser, find_user_by_email

PROVIDERS = {"google": "Google", "microsoft": "Microsoft"}


def sso_providers() -> dict[str, str]:
    """Providers set up in secrets.toml, e.g. {"google": "Google"}."""
    try:
        auth = st.secrets.get("auth", {})
    except FileNotFoundError:  # no secrets.toml at all
        return {}
    if not auth or not auth.get("redirect_uri") or not auth.get("cookie_secret"):
        return {}
    return {key: label for key, label in PROVIDERS.items() if key in auth}


def signed_in_email() -> str:
    """The verified email of the Google or Microsoft sign-in, or "" if there is none."""
    if not getattr(st.user, "is_logged_in", False):
        return ""
    if st.user.get("email_verified") is False:  # Google says so explicitly
        return ""
    return str(st.user.get("email") or st.user.get("preferred_username") or "").strip().casefold()


def account_for_sso() -> AuthUser | None:
    email = signed_in_email()
    return find_user_by_email(email) if email else None


def sso_buttons(caption: bool = True) -> None:
    providers = sso_providers()
    if not providers:
        return
    email = signed_in_email() if getattr(st.user, "is_logged_in", False) else ""
    if getattr(st.user, "is_logged_in", False) and account_for_sso() is None:
        st.error(
            f"No active FraudShield account is linked to {email or 'that sign-in'}. "
            "Ask an Admin to add your work email under Users & roles."
        )
        if st.button("Use another account", icon=":material/logout:"):
            st.logout()
        return
    with st.container(horizontal=True):
        for key, label in providers.items():
            if st.button(f"Sign in with {label}", icon=":material/login:", key=f"sso_{key}"):
                st.login(key)
    if caption:
        st.caption("or with your FraudShield username and password:")


def sso_logout() -> None:
    """Also end the Google/Microsoft session cookie when signing out of FraudShield."""
    if sso_providers() and getattr(st.user, "is_logged_in", False):
        st.logout()
