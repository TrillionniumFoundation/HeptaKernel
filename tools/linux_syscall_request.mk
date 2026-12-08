# Normalize the Linux x86-64 syscall number in a separate HIA request.
NATIVE_LINUX_SYSCALL_REQUEST_OUTPUT ?= build/native-linux-syscall-request

.PHONY: test-linux-syscall-request
test-linux-syscall-request: check-compiler | build
	$(PYTHON) -I -S -B tests/test_x86_linux_syscall_request.py \
	  --compiler "$(HEPTA_COMPILER)" \
	  --output "$(NATIVE_LINUX_SYSCALL_REQUEST_OUTPUT)"
