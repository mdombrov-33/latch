set positional-arguments

# The harness needs only Python; application dependencies are introduced incrementally.
default:
    @just --list
next:
    @python3 scripts/harness.py next
context id:
    @python3 scripts/harness.py context "$1"
start id:
    @python3 scripts/harness.py start "$1"
verify id:
    @python3 scripts/harness.py verify "$1"
block id reason:
    @python3 scripts/harness.py block "$1" "$2"
reopen id reason:
    @python3 scripts/harness.py reopen "$1" "$2"
status:
    @python3 scripts/harness.py status
check:
    @python3 scripts/harness.py check
budget:
    @python3 scripts/harness.py budget
self-test:
    @python3 -m unittest discover -s scripts/tests -v
design:
    @python3 scripts/export_design.py
