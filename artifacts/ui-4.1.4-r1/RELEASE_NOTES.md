# UI-only candidate ui-4.1.4-r1

Responsive theme, navigation, shared components, Overview, Workers, Users, Clients, Activity, Settings and User/Auth polish. No API, backend, dependency or binary changes. Reuses exact tested Batch 2 build.

Separate immutable UI artifact; does not modify Gateway 4.1.4 or Worker 3.0.4 artifacts. Mount ui/ at /app/public/ui only after separately approved deployment; retain prior UI directory and verify asset and authenticated smoke. Existing notice review limitation and source provenance limitations in RELEASE_METADATA.json. Local review only; not published or deployed.
