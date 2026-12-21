from app.ui.admin_panels import audit_log
from app.ui.style import page_header

page_header("Audit log", "Who did what, and when: approvals, role changes, settings and reports.")
audit_log()
