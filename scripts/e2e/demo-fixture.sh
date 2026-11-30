#!/usr/bin/env bash
# Shared synthetic fixture for the development and strict recording demos.
set -euo pipefail
fixture=${1:?pass an empty fixture directory}
mkdir -p "$fixture/repo"
cat > "$fixture/repo/invoice.c" <<'EOF'
unsigned invoice_total(unsigned unit_cents, unsigned quantity)
{
    return unit_cents + quantity;
}
EOF
cat > "$fixture/repo/test_invoice.c" <<'EOF'
#include <assert.h>

unsigned invoice_total(unsigned unit_cents, unsigned quantity);
int main(void)
{
    assert(invoice_total(125, 3) == 375);
    assert(invoice_total(125, 0) == 0);
    return 0;
}
EOF
cat > "$fixture/repo/Makefile" <<'EOF'
.PHONY: test
test:
	@set -e; trap 'rm -f .demo-test' EXIT; \
	  $(CC) -std=c89 -Wall -Wextra -o .demo-test invoice.c test_invoice.c; \
	  ./.demo-test
EOF
cat > "$fixture/session.json" <<'EOF'
[
  {"tool_calls":[{"name":"read_file","arguments":{"path":"invoice.c"}}]},
  {"tool_calls":[{"name":"edit_file","arguments":{"path":"invoice.c","old_text":"    return unit_cents + quantity;","new_text":"    return unit_cents * quantity;"}}]},
  {"tool_calls":[{"name":"run_tests","arguments":{}}]},
  {"tool_calls":[{"name":"finish","arguments":{"summary":"Multiply the unit price by quantity; cover a multi-unit order and a zero-quantity order."}}]}
]
EOF
