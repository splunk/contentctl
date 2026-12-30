import datetime
import time

import pytest

from contentctl.actions.new_content import NewContent
from contentctl.objects.deployment import Deployment
from contentctl.objects.macro import Macro


@pytest.fixture(params=["UTC-14", "UTC+12"])
def local_timezone(request, monkeypatch):
    """Time zones 14 hours ahead of and 12 hours behind UTC.

    At any time of the day, the local date of at least one of them is not the UTC date.
    """
    monkeypatch.setenv("TZ", request.param)
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def utc_today() -> datetime.date:
    return datetime.datetime.now(datetime.UTC).date()


def test_macro_default_date_is_utc(local_timezone):
    macro = Macro(name="my_macro", definition="index=main", description="A macro")
    assert macro.date == utc_today()


def test_inline_deployment_date_is_utc(local_timezone):
    deployment = Deployment.getDeployment(
        {
            "scheduling": {
                "cron_schedule": "0 * * * *",
                "earliest_time": "-70m@m",
                "latest_time": "-10m@m",
                "schedule_window": "auto",
            },
            "alert_action": {},
            "type": "TTP",
        },
        type("Info", (), {"data": {"name": "My Detection"}, "context": {}}),
    )
    assert deployment.date == utc_today()


def test_new_story_date_is_utc(local_timezone, monkeypatch):
    monkeypatch.setattr(
        "contentctl.actions.new_content.questionary.prompt",
        lambda *args, **kwargs: {
            "story_name": "My Story",
            "story_author": "Me",
            "category": ["Malware"],
            "usecase": "Advanced Threat Detection",
        },
    )
    assert NewContent().buildStory()["date"] == utc_today().isoformat()
