# Recheck business behavior and performance

For each original candidate, state the narrowest observable effect on a valid input. Trace where the input comes from, the changed operation and what consumes its result. Read the relevant caller, callee and guard together. A method name or a different overload cannot establish the contract. If a necessary definition is missing, name it.

Try a control that distinguishes the proposed explanation from its strongest alternative. For state changes, follow the same object or job through each guard and callback. For a counter, work through the initial value, every update and the exact terminal predicate on the last legitimate event. For a cost, count the operation on the real input type, including the unchanged path and any bound. Call a cost measurable in time only with timing evidence.

Keep the effect separate from its importance. Use these fields in each ordinary candidate's existing JSON object. Give each free-text field one short sentence.

```json
{"claim_check":{"effect":"supported","impact":"actionable","evidence":"Source location or measured row and what it establishes.","control":"A contrasting ordinary input or schedule and its outcome.","patch_control":"The outcome the fix changes and the nearby behavior it must preserve."}}
```

- `effect` is `supported`, `contradicted` or `unresolved`. Contradiction needs counterevidence for the **same** input, path and claimed effect. If evidence for another path is missing, preserve whatever the current path establishes.
- `impact` is `actionable`, `bounded` or `unresolved`. A supported, material regression can be confirmed. A supported but immaterial effect can use the existing `REFUTED` disposition with `impact: "bounded"`; explain its bound in the disposition reason. Keep it recognizable as an observation. Use `NEEDS_EVIDENCE` when a missing fact decides the outcome, and name the smallest check that would settle it.
- For a confirmed finding fill `patch_control` and keep the existing repair and confidence requirements. Work the trigger and a normal control through the proposed edit. Say whether you traced source or executed it. A proposed edit that disrupts the control needs a different repair. Preserve the finding's original ID and decisive evidence.
