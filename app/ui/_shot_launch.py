"""Scratch launcher: run the real app already signed in, for screenshots only."""
import os, sys, runpy
ROOT = "e:/claude-project/FraudShield"
sys.path.insert(0, ROOT); os.chdir(ROOT)
import streamlit as st
from app.services.auth import AuthUser
if st.session_state.get("authenticated_user") is None:
    st.session_state["authenticated_user"] = AuthUser(1, "tester", "Leyla K.", "Admin")
runpy.run_path(os.path.join(ROOT, "app/ui/streamlit_app.py"), run_name="__main__")
