---
title: "FitTrackee: A Private Workout's Full GPS Route Could Be Read by Anyone"
date: 2026-12-29
target: "SamR1/FitTrackee"
severity: High
identifier: "GHSA-r474-2945-r94v"
advisory_url: "https://github.com/SamR1/FitTrackee/security/advisories/GHSA-r474-2945-r94v"
summary: "GHSA-r474-2945-r94v is a broken-access-control flaw in FitTrackee. The effective map visibility of a workout was computed from the raw stored analysis visibility instead of the workout-clamped value, and changing workout visibility on its own did not re-clamp the stored child values. A workout could become fully private while its route endpoints still served the complete GPS track to anonymous visitors. This is an incomplete fix of CVE-2026-77479, which repaired only the chart endpoint. Fixed in v1.4.1."
---

## Summary

`GHSA-r474-2945-r94v` is a broken-access-control flaw in `FitTrackee`, a
self-hosted workout and fitness tracker. FitTrackee lets a workout owner set
three independent visibility levels: `workout_visibility` for the activity,
`analysis_visibility` for the performance charts, and `map_visibility` for the
GPS route. The design intent, stated in the code, is that these are strictly
nested: the workout level overrides the analysis level when it is stricter, and
the analysis level overrides the map level when it is stricter. A private
workout is therefore meant to keep its route private.

That nesting was broken. The effective map visibility was computed from the raw
stored analysis value rather than the workout-clamped one, and changing only the
workout visibility did not re-clamp the stored child values. A workout could end
up fully private while its stored map and analysis values stayed public, and in
that state the two route endpoints returned the complete latitude and longitude
track to anyone, including unauthenticated visitors.

This was found while reviewing the fix for `CVE-2026-77479`
(`GHSA-ccv3-xq4j-5gw7`), which repaired the `chart_data` endpoint. The route
endpoints below were not covered by that fix, and the root cause here is
different: the map visibility calculation itself failed to inherit the workout
level.

Affected endpoints (latest release at the time, v1.4.0):

- `GET /api/workouts/<id>/geojson`
- `GET /api/workouts/<id>/geojson/segment/<segment_id>`
- `GET /api/workouts/map/<map_id>` (same root cause, serves the rendered route image)

## Background

Three visibility fields, meant to nest, are only safe if the inner field is
always at least as strict as the outer one. FitTrackee enforces that at read
time with two computed properties that clamp a child level against a parent
level. The route gate reads the map property and nothing else, so the whole
protection rests on that one computed value being correct.

## The vulnerability

The sink is in `fittrackee/workouts/models.py`:

```python
@property
def calculated_analysis_visibility(self) -> VisibilityLevel:
    return get_calculated_visibility(
        visibility=self.analysis_visibility,
        parent_visibility=self.workout_visibility,     # analysis clamped by workout
    )

@property
def calculated_map_visibility(self) -> VisibilityLevel:
    return get_calculated_visibility(
        visibility=self.map_visibility,
        parent_visibility=self.analysis_visibility,    # raw analysis, not workout-clamped
    )
```

`calculated_map_visibility` uses `self.analysis_visibility`, the raw stored
value, as its parent. It never sees `workout_visibility`. The intended
transitivity holds only if the stored `analysis_visibility` is always at least
as strict as `workout_visibility`, and the update service did not keep that
true.

`fittrackee/workouts/services/workout_update_service.py` wrote the workout
visibility directly, and re-clamped the stored analysis and map values only when
they were sent in the same request:

```python
if "workout_visibility" in self.workout_data:
    self.workout.workout_visibility = self.workout_data["workout_visibility"]   # no re-clamp
```

So changing only `workout_visibility` left the stored analysis and map values
untouched. Starting from everything public and then setting just the workout to
private produced:

- stored: `workout_visibility=private`, `analysis_visibility=public`, `map_visibility=public`
- `calculated_analysis_visibility` = clamp(public, parent=private) = private (correct)
- `calculated_map_visibility` = clamp(public, parent=public) = public (wrong)

The geojson and map branches of `get_workout_data` authorize with
`can_view(workout, "calculated_map_visibility", auth_user)` and nothing else.
With the state above, `can_view` returns true for an anonymous caller, so the
full route is served even though the workout itself is private.

## Impact

An unauthenticated attacker could retrieve the exact latitude and longitude of
every GPS point of a workout the owner had marked private. For a fitness tracker
that is the precise home or workplace location and movement pattern of a named
user, which is the specific harm the separate map privacy control exists to
prevent. The attacker needs only the workout short id, which appears in public
listings, feeds, and shared links while the workout is public, and which stays
valid after the workout is made private.

The owner reaches the vulnerable state through ordinary, supported actions. The
common pattern is sharing an activity publicly and then later deciding to hide
it, which a user reasonably expects to also hide its route.

A proof of concept drove the real application end to end: the real Flask app, a
real PostgreSQL and PostGIS database, real route dispatch, the real update
service, and the real `can_view` check, with the anonymous requests issued from
a client that held no session cookie.

1. Register a user, upload a workout with `workout_visibility=public`.
2. Set `analysis_visibility=public` and `map_visibility=public`.
3. Change only `workout_visibility` to private.
4. From an anonymous client, request the route endpoints.

```
[after flip]  raw: workout=private analysis=public map=public | calc: analysis=private map=public
ANON GET /geojson: 200 | coordinates leaked: True
  SAMPLE: {"data": {"geojson": {"coordinates": [[[2.294481, 48.85837], [2.2947, 48.8585], ...
ANON GET /workouts/<id> (whole workout): 404 (private workout itself hidden)
```

The anonymous caller received every track point of a workout that was otherwise
hidden: the workout detail endpoint returned 404 for the same caller. A control
workout created private from the start was correctly denied, which confirms the
gate works and the defect is specifically the stale map visibility.

The advisory scores it `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (7.5,
High), the same vector as the related `CVE-2026-77479`, with broader reach
because the whole workout is private here, not only its map.

## The fix

Version 1.4.1 fixed it in `WorkoutUpdateService` by re-clamping the stored child
values whenever a parent level changes, not only when the child is sent in the
same request. When `workout_visibility` changes on its own, the service now
recalculates the stored `analysis_visibility` against the new workout level, and
then recalculates the stored `map_visibility` against that updated analysis
value:

```python
elif "workout_visibility" in self.workout_data:
    # recalculate analysis_visibility if not provided
    self.workout.analysis_visibility = get_calculated_visibility(
        visibility=self.workout.analysis_visibility,
        parent_visibility=self.workout.workout_visibility,
    )
...
elif ("analysis_visibility" in self.workout_data
      or "workout_visibility" in self.workout_data):
    # recalculate map_visibility if not provided
    self.workout.map_visibility = get_calculated_visibility(
        visibility=self.workout.map_visibility,
        parent_visibility=self.workout.analysis_visibility,
    )
```

Because analysis is clamped to the workout level first and map is then clamped to
that updated analysis value, the stored values can no longer be left public under
a private workout. The transitivity the design assumed is now restored at write
time, so the read-time `calculated_map_visibility` sees a correctly clamped
parent.

If you run FitTrackee, update to v1.4.1 or later.

## Timeline

- 2026-12-11: Reported privately to the maintainer.
- 2026-12-29: Advisory `GHSA-r474-2945-r94v` published, fixed in `v1.4.1`.

## Disclosure

Public advisory:
[GHSA-r474-2945-r94v](https://github.com/SamR1/FitTrackee/security/advisories/GHSA-r474-2945-r94v),
fixed in [v1.4.1](https://github.com/SamR1/FitTrackee/releases/tag/v1.4.1). It
extends the earlier
[`CVE-2026-77479`](https://github.com/SamR1/FitTrackee/security/advisories/GHSA-ccv3-xq4j-5gw7),
whose fix covered only the chart endpoint and left the GPS route endpoints
exposed under the same broken visibility inheritance.
