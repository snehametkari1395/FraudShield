from collections.abc import Iterable

from ics import Calendar, Event

from app.models import ObligationRecord


def serialize_obligations(obligations: Iterable[ObligationRecord]) -> str:
    calendar = Calendar()
    for obligation in obligations:
        event = Event(
            name=f"{obligation.obligation_type}: {obligation.provider or 'SentinelDesk reminder'}",
            begin=obligation.due_date,
            description=f"SentinelDesk obligation status: {obligation.status}",
        )
        event.make_all_day()
        calendar.events.add(event)
    return calendar.serialize()
