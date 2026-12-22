"""Simulated vaccine-fridge logs, signed by a software device.

The simulator exists for demos, tests and the ColdGuard example. Its records
are real SignedSense records; only the temperatures are made up.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Iterator, List, Optional

from .device import Device
from .record import Quantity, Reading, Record

PROFILES = ("normal", "excursion", "freeze", "door")


@dataclass
class Sample:
    time_ms: int
    temperature_c: float
    door_open: bool


def fridge_samples(
    profile: str,
    start_ms: int,
    interval_s: int,
    hours: float,
    seed: int = 1,
) -> Iterator[Sample]:
    """Temperatures of a 2-8 °C vaccine fridge, with an event chosen by ``profile``."""
    if profile not in PROFILES:
        raise ValueError(f"unknown profile {profile!r}; choose from {', '.join(PROFILES)}")
    rng = random.Random(seed)  # noqa: S311 - simulated noise, not cryptography
    n = int(hours * 3600 // interval_s) + 1
    for i in range(n):
        t_h = i * interval_s / 3600.0
        # Compressor cycling around 5 °C.
        temp = 5.0 + 0.8 * math.sin(2 * math.pi * t_h / 1.5) + rng.gauss(0, 0.08)
        door = False
        mid = hours / 2
        if profile == "excursion" and mid <= t_h < mid + 6:
            # Power cut: warms towards room temperature, then recovers.
            temp += 20.0 * (1 - math.exp(-(t_h - mid) / 1.2))
        elif profile == "excursion" and mid + 6 <= t_h < mid + 8:
            temp += 20.0 * (1 - math.exp(-6 / 1.2)) * math.exp(-(t_h - mid - 6) / 0.4)
        elif profile == "freeze" and mid <= t_h < mid + 3:
            temp -= 7.5 * (1 - math.exp(-(t_h - mid) / 0.5))
        elif profile == "door" and int(t_h * 4) % 24 == 0:
            door = True
            temp += 2.5
        yield Sample(start_ms + i * interval_s * 1000, round(temp, 2), door)


def simulate(
    device: Device,
    profile: str = "normal",
    start_ms: int = 1_764_547_200_000,  # 2025-12-01T00:00:00Z
    interval_s: int = 300,
    hours: float = 24.0,
    seed: int = 1,
    reboot_every: Optional[int] = None,
) -> List[Record]:
    """Produce a signed log. ``reboot_every`` restarts the device every N records."""
    out: List[Record] = []
    device.boot()
    for i, s in enumerate(fridge_samples(profile, start_ms, interval_s, hours, seed)):
        if reboot_every and i and i % reboot_every == 0:
            device.boot()
        readings = [
            Reading.from_value(0, Quantity.TEMPERATURE, s.temperature_c, -2),
            Reading(1, Quantity.CONTACT, 0, 1 if s.door_open else 0),
        ]
        out.append(device.record(readings, time_ms=s.time_ms, time_synced=True))
    return out
