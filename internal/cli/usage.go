package cli

const usage = `Sigilscan finds leaked secrets in folders and git history. It never uses the network.

Usage:
  sigilscan dir [path]          scan a folder or one file
  sigilscan git [path]          scan every commit reachable from any ref
  sigilscan staged [path]       scan what is about to be committed
  sigilscan hook install        add a pre-commit hook to one repository
  sigilscan hook uninstall      remove that hook
  sigilscan hook status         show whether the hook is there
  sigilscan rules               list the rules
  sigilscan version             print the version

Scan options:
  --report FORMAT[=PATH]        text, json, sarif or html; repeat it for several
  --baseline FILE               hide findings recorded in FILE
  --write-baseline FILE         record the current findings and exit 0 (dir, git)
  --range REVISIONS             scan only these commits, such as main..HEAD (git)
  --min-confidence LEVEL        low, medium or high (default medium)
  --min-severity LEVEL          low, medium, high or critical (default low)
  --config FILE                 use FILE instead of .sigilscan.json in the target
  --no-config                   ignore .sigilscan.json
  --no-ignore                   scan files that .gitignore hides (dir)
  --max-file-size SIZE          skip larger files (default 10mb)
  --workers N                   parallel workers (default: number of CPUs)
  --reveal                      print secrets in full (text and json only)
  --exit-zero                   exit 0 even when secrets are found

Exit codes:
  0  no secrets      1  secrets found      2  wrong usage or a failed scan
  3  no secrets found, but some files could not be read

Allow one line by writing sigilscan:allow on it, or sigilscan:allow=rule-id.
`
