# Changelog

## 0.2.0

- Reworked the Qt workspace with one explorer for functions, strings, and imports, a compact listing, and a history panel that opens on demand.
- Moved GUI edits to a background queue and improved scroll responsiveness.
- Reanalyze the latest snapshot after byte, definition, or function edits. Added work budgets for function analysis and linear scanning for wide strings.
- Recover guarded x86-64 switch jump targets from absolute or table-relative entries. Publish the targets in the control-flow graph and cross-references.
- Enforce journal limits before saving changes and roll back interrupted writes. The project format remains compatible with 0.1.
- The minimum supported Rust version is 1.89. The GUI uses Qt Widgets directly and no longer requires Qt Advanced Docking System.

This preview supports x86-64 ELF. The README documents current limitations, including handling of untrusted inputs.
