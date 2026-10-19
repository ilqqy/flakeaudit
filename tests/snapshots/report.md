# flakeaudit report for host example-host

- Flake: .
- Rules: 5 (2 failed, 1 could not be checked, 1 passed, 1 not applicable)

| Result | Severity | Rule | Title |
| --- | --- | --- | --- |
| FAIL | critical | EX-005 | Critical rule that fails |
| FAIL | high | EX-002 | High rule that fails |
| ERROR | medium | EX-003 | Medium rule that errors |
| PASS | low | EX-001 | Low rule that passes |
| N/A | critical | EX-004 | Applies only to a service |

## Failed rules

### EX-005: Critical rule that fails

- Severity: critical
- Option: `example.ex_005`
- Found: e is "yes"

Why EX-005 matters.

```nix
e = "no";
```

### EX-002: High rule that fails

- Severity: high
- Option: `example.ex_002`
- Found: b is true

Why EX-002 matters.

```nix
# First remove the old setting.
b = false;
```

## Rules that could not be checked

### EX-003: Medium rule that errors

- Severity: medium
- Option: `example.ex_003`
- Error: could not read example.ex\_003: nix evaluation failed: value \`x\` is \<b\>bold\</b\> \| \[link\](http://example.invalid)  \[31mred \[0m second line
