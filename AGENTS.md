# AGENTS.md -- simulacra

Orientation notes for coding agents working in this repo.  This file is a map and a few conventions, not a substitute for the spec.

## Where things live

- **DESIGN.md** -- the canonical, living spec.  Implementation follows it; sections compress into pointers to code as they land.  Long, with a table of contents near the top.  The **"Pending Design Decisions"** section near the end is where deferred design work accumulates; some subsections are explicitly marked as requiring operator input (do not resolve those unilaterally).
- **PHASES.md** -- the implementation roadmap and each phase's contract (goal, implementation list, test-coverage targets).  Phases marked ~~struck through~~ are complete; the first unstruck entry is the current work.  Open questions that must be settled *before* a phase is implemented live in a "Blocking decisions" block inside that phase's entry.
- **TODO.md** -- open decisions **Tianon (the user) needs to make** or drive through a discussion.  This is the canonical home for such decisions, even when PHASES.md or DESIGN.md carry supporting detail -- those files point back here, never the reverse.
- SECURITY.md, coding-standards-go.md -- security model and Go style, respectively.

## Conventions that matter

- **Decisions Tianon needs to make live in TODO.md.**  When you find an unresolved design question in DESIGN.md or PHASES.md that is a *choice* (with real alternatives and no committed answer), surface it to Tianon and get it into TODO.md -- don't bake an answer into the spec.  Implementer-level uncertainty (verify this kernel behavior, check this tool's adoption) stays as a note where the work is.
- **TODO.md format:** the header comments at the top of the file specify the layout.
- **Phase references are load-bearing.**  Renumbering a phase requires the repo-wide reference audit described in PHASES.md ("Renumbering requires a repo-wide reference audit"), not just editing the phase entry.
- **Don't resolve "operator input" items.**  DESIGN.md §Pending Design Decisions marks certain items (e.g. Daemon transparency gaps) as requiring operator input when their phase's design begins.  Leave them pending; they belong in TODO.md when the time comes.

## Quick-start hints

- To find what a given phase owes: read its PHASES.md entry, then follow the "§..." pointers into DESIGN.md.
- To find what's blocking the current phase: PHASES.md, current phase entry → "Blocking decisions" (back-references into TODO.md).
- `main.go` + `pkg/` are the implementation; package stubs exist for planned packages (see Phase 0 in PHASES.md).
