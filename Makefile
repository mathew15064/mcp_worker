.DEFAULT_GOAL := help
.PHONY: help build test deploy

# The operator supplies the exact prepared manual transaction, not "latest".
DEPLOY_DIR ?=
TEST_COMMAND ?=
export DEPLOY_DIR TEST_COMMAND

help:
	@printf '%s\n' 'make build' 'make test TEST_COMMAND="focused test command"' 'make deploy DEPLOY_DIR=/absolute/prepared/manual'

build:
	./scripts/build.sh auto

test:
	@test -n "$$TEST_COMMAND" || { echo 'Select the focused test for this change using TEST_COMMAND.' >&2; exit 2; }
	./scripts/build.sh auto --verify
	@/bin/sh -ec "$$TEST_COMMAND"

deploy:
	@test -n "$$DEPLOY_DIR" || { echo 'Set DEPLOY_DIR to the exact approved manual transaction.' >&2; exit 2; }
	@test "$$(id -u)" = 0 && test -t 0 && test -t 1 || { echo 'Independent interactive root console required.' >&2; exit 1; }
	@test "$$(realpath -- "$$DEPLOY_DIR")" = "$$DEPLOY_DIR" && test "$$(stat -c '%u' -- "$$DEPLOY_DIR/owner-run.sh")" = 0 && test -f "$$DEPLOY_DIR/owner-run.sh" && test ! -L "$$DEPLOY_DIR/owner-run.sh" || { echo 'Invalid manual transaction.' >&2; exit 1; }
	@cd "$$DEPLOY_DIR" && /bin/bash ./owner-run.sh --deploy --allow-worker-interruption
