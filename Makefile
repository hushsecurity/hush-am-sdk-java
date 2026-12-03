MVN := ./mvnw -B -ntp

.PHONY: all
all: lint build

.PHONY: build
build:
	@$(MVN) verify

.PHONY: test
test:
	@$(MVN) test

.PHONY: lint
lint:
	@$(MVN) spotless:check

.PHONY: format
format:
	@$(MVN) spotless:apply

.PHONY: clean
clean:
	@$(MVN) clean
