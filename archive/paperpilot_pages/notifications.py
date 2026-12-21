import streamlit as st

from app.ui.style import page_header
from app.services.documents import (
    generate_notifications,
    list_notifications,
    update_notification_status,
)


page_header(
    "Notifications",
    "Overdue obligations and upcoming contract renewals requiring attention.",
    ":material/notifications_active:",
)

generate_notifications()
filter_value = st.segmented_control(
    "Show",
    ["All", "Unread", "Read", "Dismissed"],
    default="All",
)
notifications = list_notifications(filter_value)
unread_count = sum(
    item.status == "Unread"
    for item in list_notifications("All")
)

c1, c2 = st.columns(2)
c1.metric("Unread", unread_count)
c2.metric("Total", len(list_notifications("All")))

if not notifications:
    st.success("No notifications in this view.")
    st.stop()

for notification in notifications:
    with st.container(border=True):
        left, right = st.columns([4, 1])
        with left:
            st.markdown(
                f"**{notification.title}**"
            )
            st.caption(notification.detail)
            st.caption(
                f"{notification.category} · "
                f"{notification.created_at:%Y-%m-%d %H:%M}"
            )
        with right:
            status = st.selectbox(
                "Status",
                ["Unread", "Read", "Dismissed"],
                index=["Unread", "Read", "Dismissed"].index(
                    notification.status
                ),
                key=f"notification_status_{notification.id}",
            )
            if st.button(
                "Update",
                key=f"notification_update_{notification.id}",
                width="stretch",
            ):
                if update_notification_status(notification.id, status):
                    st.rerun()
