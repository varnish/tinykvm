#include <catch2/catch_test_macros.hpp>

#include <tinykvm/machine.hpp>
#include <tinykvm/amd64/amd64.hpp>
#include <tinykvm/amd64/idt.hpp>
#include <linux/kvm.h>
extern std::vector<uint8_t> build_and_load(const std::string& code);
static const uint64_t MAX_MEMORY = 8ul << 20; /* 8MB */
static const std::vector<std::string> env {
	"LC_TYPE=C", "LC_ALL=C", "USER=root"
};

TEST_CASE("Initialize KVM", "[Initialize]")
{
	// Create KVM file descriptors etc.
	tinykvm::Machine::init();
}

TEST_CASE("Instantiate machines", "[Instantiate]")
{
	const auto binary = build_and_load(R"M(
int main() {
	return 666;
})M");

	tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };

	// The starting address is somewhere in the program area
	REQUIRE(machine.start_address() > 0x400000);
	REQUIRE(machine.stack_address() > machine.start_address());
}

TEST_CASE("Runtime setup and execution", "[Output]")
{
	const auto binary = build_and_load(R"M(
#include <string.h>
int main(int argc, char** argv) {
	if (strcmp(argv[0], "are we passing this correctly?") == 0)
		return 666;
	else
		return -1;
})M");

	tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };
	// We need to create a Linux environment for runtimes to work well
	machine.setup_linux({"are we passing this correctly?"}, env);
	machine.run(2.0f);

	REQUIRE(machine.return_value() == 666);
}

TEST_CASE("Execution timeout", "[Output]")
{
	const auto binary = build_and_load(R"M(
#include <string.h>
int main() {
	while (1);
})M");

	tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };
	// We need to create a Linux environment for runtimes to work well
	machine.setup_linux({"are we passing this correctly?"}, env);
	REQUIRE_THROWS([&] {
		machine.run(1.0f);
	}());
}

TEST_CASE("Catch output from write system call", "[Output]")
{
	bool output_is_hello_world = false;
	const auto binary = build_and_load(R"M(
extern long write(int, const void*, unsigned long);
int main() {
	write(1, "Hello World!", 12);
})M");

	tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };
	// We need to create a Linux environment for runtimes to work well
	machine.setup_linux({"basic"}, env);

	machine.set_printer([&] (const char* data, size_t size) {
		std::string text{data, data + size};
		output_is_hello_world = (text == "Hello World!");
	});
	// Run for at most 4 seconds before giving up
	machine.run(4.0f);

	// We require that the write system call forwarded to the printer
	// and the data matched 'Hello World!'.
	REQUIRE(output_is_hello_world);
}

TEST_CASE("readlinkat failure path does not overflow copy", "[Output][Syscall]")
{
	const auto binary = build_and_load(R"M(
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

int main() {
	char buf[32];
	errno = 0;
	long rc = readlinkat(AT_FDCWD, "/proc/self/fd/999999", buf, sizeof(buf));
	if (rc != -1) return 21;
	if (errno <= 0) return 22;
	return 0;
}
)M");

	tinykvm::Machine machine{binary, {.max_mem = MAX_MEMORY}};
	machine.fds().set_open_readable_callback(
	[&](std::string& path) -> bool {
		(void)path;
		return true;
	});
	machine.setup_linux({"readlinkat-check"}, env);
	machine.run(2.0f);

	REQUIRE(machine.return_value() == 0);
}

TEST_CASE("Syscalls work with non-SMAP trampoline", "[Syscall]")
{
	const auto binary = build_and_load(R"M(
#define _GNU_SOURCE
#include <time.h>
#include <unistd.h>
int main() {
	struct timespec ts = {0, 0};
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 1;
	if (write(1, "ok", 2) != 2)
		return 2;
	return 0;
}
)M");

	tinykvm::Machine machine{binary, {.max_mem = MAX_MEMORY}};
	auto sregs = machine.get_special_registers();
	sregs.cr4 &= ~uint64_t(CR4_SMAP);
	machine.set_special_registers(sregs);

	auto& mem = machine.main_memory();
	tinykvm::setup_amd64_exceptions(
		mem.physbase + tinykvm::INTR_ASM_ADDR,
		mem.at(mem.physbase + tinykvm::IDT_ADDR),
		mem.at(mem.physbase + tinykvm::INTR_ASM_ADDR),
		false);

	const auto* code = reinterpret_cast<const uint8_t*>(
		mem.at(mem.physbase + tinykvm::INTR_ASM_ADDR, 4096));
	for (size_t i = 0; i + 2 < 4096; i++) {
		REQUIRE_FALSE((code[i] == 0x0f && code[i + 1] == 0x01 &&
			(code[i + 2] == 0xca || code[i + 2] == 0xcb)));
	}

	machine.set_printer([](const char*, size_t) {});
	machine.setup_linux({"nosmap"}, env);
	machine.run(4.0f);

	REQUIRE(machine.return_value() == 0);
}
