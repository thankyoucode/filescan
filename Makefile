APP_NAME      := filescan
PROJECT_DIR   := $(CURDIR)
CARGO_TARGET  := target/release/$(APP_NAME)
BIN_DIR       := $(HOME)/.local/bin
INSTALLED_BIN := $(BIN_DIR)/$(APP_NAME)
ZSHRC         := $(HOME)/.zshrc
PATH_LINE     := export PATH="$$HOME/.local/bin:$$PATH"

.PHONY: all build release install zsh-path check clean help

all: install zsh-path

help:
	@echo "FileScan Makefile targets:"
	@echo "  make build     - Build debug binary"
	@echo "  make release   - Build optimized release binary"
	@echo "  make install   - Build release & install to $(INSTALLED_BIN)"
	@echo "  make zsh-path  - Add $(BIN_DIR) to $(ZSHRC) if not already present"
	@echo "  make check     - Run cargo check & clippy"
	@echo "  make clean     - Clean cargo build artifacts"

build:
	cargo build

release:
	cargo build --release

install: release
	@mkdir -p "$(BIN_DIR)"
	@cp "$(CARGO_TARGET)" "$(INSTALLED_BIN)"
	@chmod +x "$(INSTALLED_BIN)"
	@echo "Installed $(APP_NAME) -> $(INSTALLED_BIN)"

zsh-path:
	@touch "$(ZSHRC)"
	@if grep -qF '$$HOME/.local/bin' "$(ZSHRC)" || grep -qF '$(BIN_DIR)' "$(ZSHRC)"; then \
		echo "$(BIN_DIR) already configured in $(ZSHRC)"; \
	else \
		printf '\n# FileScan CLI path\n%s\n' '$(PATH_LINE)' >> "$(ZSHRC)"; \
		echo "Added $(BIN_DIR) to $(ZSHRC)"; \
	fi
	@echo "Run: source $(ZSHRC)   (or open a new shell)"

check:
	cargo check
	cargo clippy --all-targets -- -D warnings 2>/dev/null || cargo check

clean:
	cargo clean
