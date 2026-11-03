#include <catch2/catch_test_macros.hpp>
#include <catch2/matchers/catch_matchers_string.hpp>
#include <cerrno>
#include <chrono>
#include <exception>
#include <stdexcept>
#include <thread>
#include <time.h>

#include <tinykvm/machine.hpp>
extern std::vector<uint8_t> build_and_load(const std::string& code);
static const uint64_t MAX_MEMORY = 32ul << 20; /* 32MB */
static const uint64_t MAX_COWMEM =  8ul << 20; /* 8MB */
static const std::vector<std::string> env {
	"LC_TYPE=C", "LC_ALL=C", "USER=root"
};

/* Runs fn on a new thread, and rethrows anything it threw on this one,
   so that a failure fails the test instead of terminating the binary. */
template <typename F>
static void run_on_new_thread(F&& fn)
{
	std::exception_ptr error;
	std::thread([&] {
		try {
			fn();
		} catch (...) {
			error = std::current_exception();
		}
	}).join();
	if (error)
		std::rethrow_exception(error);
}

/* True when no execution timer is left armed on this thread: a leaked
   timer keeps firing every 20ms, which interrupts the sleep. */
static bool thread_timer_is_quiet()
{
	struct timespec ts { .tv_sec = 0, .tv_nsec = 100'000'000L };
	while (nanosleep(&ts, &ts) < 0) {
		if (errno == EINTR)
			return false;
	}
	return true;
}

TEST_CASE("Initialize KVM", "[Initialize]")
{
	// Create KVM file descriptors etc.
	tinykvm::Machine::init();
}

TEST_CASE("Multiple timeouts inside guest", "[Timeout]")
{
	const auto good_binary = build_and_load(R"M(
int main() {
	return 0;
})M");
	const auto bad_binary = build_and_load(R"M(
int main() {
	while (1);
})M");

	std::vector<std::thread> threads;

	for (size_t i = 0; i < 100; i++)
	{
		// Good program
		threads.push_back(std::thread([&] {
			tinykvm::Machine machine { good_binary, { .max_mem = MAX_MEMORY } };
			machine.setup_linux({"timeout"}, env);
			// This must *NOT* cause a timeout exception
			try {
				machine.run(1.0f);
			} catch (const tinykvm::MachineTimeoutException& e) {
				throw std::runtime_error("Timeout in good program");
			}
		}));
		// Bad program
		threads.push_back(std::thread([&] {
			tinykvm::Machine machine { bad_binary, { .max_mem = MAX_MEMORY } };
			machine.setup_linux({"timeout"}, env);
			// This must cause a timeout exception
			try {
				machine.run(1.0f);
			} catch (const tinykvm::MachineTimeoutException& e) {
				return;
			}
			throw std::runtime_error("No timeout");
		}));
	}
	for (auto& thread : threads)
		thread.join();
}

TEST_CASE("Multiple timeouts in Linux system call", "[Timeout]")
{
	const auto binary = build_and_load(R"M(
extern long write(int, const void*, unsigned long);
int main() {
	while (1) {
		//for (volatile unsigned long i = 0; i < 40000000UL; i++);
		write(1, "Hello World!", 12);
	}
})M");

	std::vector<std::thread> threads;

	for (size_t i = 0; i < 100; i++)
	{
		threads.push_back(std::thread([&] {
			tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };
			machine.setup_linux({"timeout"}, env);
			// This will cause every write to sleep for 1 second.
			machine.set_printer([&] (const char*, size_t) {
				std::this_thread::sleep_for(std::chrono::seconds(1));
			});
			// This must cause a timeout exception
			try {
				machine.run(1.0f);
			} catch (const tinykvm::MachineTimeoutException& e) {
				return;
			}
			throw std::runtime_error("No timeout");
		}));
	}
	for (auto& thread : threads)
		thread.join();
}

TEST_CASE("Timeout on a thread other than the creator", "[Timeout]")
{
	const auto binary = build_and_load(R"M(
int main() {
	return 0;
}
extern void loops_forever() {
	while (1);
}
extern void returns() {
})M");

	// The VM and its vCPU are created on this thread
	tinykvm::Machine machine { binary, { .max_mem = MAX_MEMORY } };
	machine.setup_linux({"timeout"}, env);
	machine.run(4.0f);
	const auto loop_addr = machine.address_of("loops_forever");
	const auto ret_addr = machine.address_of("returns");
	REQUIRE(loop_addr != 0x0);
	REQUIRE(ret_addr != 0x0);

	// ... and run from other threads, with no migration
	for (int i = 0; i < 3; i++) {
		bool timed_out = false;
		run_on_new_thread([&] {
			try {
				machine.timed_vmcall(loop_addr, 0.25f);
			} catch (const tinykvm::MachineTimeoutException&) {
				timed_out = true;
			}
		});
		REQUIRE(timed_out);

		bool quiet = false;
		run_on_new_thread([&] {
			machine.timed_vmcall(ret_addr, 0.25f);
			quiet = thread_timer_is_quiet();
		});
		REQUIRE(quiet);
	}
	REQUIRE(thread_timer_is_quiet());
}

static const char* inner_program = R"M(
#define _GNU_SOURCE
#include <time.h>
int main() {
	return 0;
}
extern void returns() {
}
extern void spins_100ms() {
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	do {
		clock_gettime(CLOCK_MONOTONIC, &t1);
	} while ((t1.tv_sec - t0.tv_sec) * 1000000000L
		+ (t1.tv_nsec - t0.tv_nsec) < 100000000L);
}
extern void loops_forever() {
	while (1);
}
)M";
static const char* outer_program = R"M(
extern long write(int, const void*, unsigned long);
int main() {
	while (1) {
		write(1, "Hello World!", 12);
	}
})M";

/* Runs the outer VM with the given timeout, where every write() from it
   calls into the inner VM at inner_func, with a (longer) timeout of 4s,
   on the same thread. Returns the elapsed time and number of inner calls. */
static std::pair<std::chrono::milliseconds, size_t>
run_nested(const char* inner_func, float outer_timeout)
{
	const auto outer_binary = build_and_load(outer_program);
	const auto inner_binary = build_and_load(inner_program);

	tinykvm::Machine inner { inner_binary, { .max_mem = MAX_MEMORY } };
	inner.setup_linux({"inner"}, env);
	inner.run(4.0f);
	const auto func_addr = inner.address_of(inner_func);
	REQUIRE(func_addr != 0x0);

	tinykvm::Machine outer { outer_binary, { .max_mem = MAX_MEMORY } };
	outer.setup_linux({"outer"}, env);

	const auto t0 = std::chrono::steady_clock::now();
	size_t inner_calls = 0;
	outer.set_printer([&] (const char*, size_t) {
		// Fail instead of hanging if the outer timeout never fires
		if (std::chrono::steady_clock::now() - t0 > std::chrono::seconds(3))
			throw std::runtime_error("The outer timeout did not fire");
		inner_calls++;
		inner.timed_vmcall(func_addr, 4.0f);
	});

	REQUIRE_THROWS_AS(outer.run(outer_timeout), tinykvm::MachineTimeoutException);
	const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
		std::chrono::steady_clock::now() - t0);
	return { elapsed, inner_calls };
}

TEST_CASE("Nested run restores the outer timeout", "[Timeout]")
{
	const auto [elapsed, inner_calls] = run_nested("returns", 0.5f);
	REQUIRE(inner_calls > 0);
	REQUIRE(elapsed < std::chrono::milliseconds(1500));
	REQUIRE(thread_timer_is_quiet());
}

TEST_CASE("Nested run time is charged to the outer timeout", "[Timeout]")
{
	// Each inner call takes ~100ms, which must count towards the outer
	// 0.5s timeout, and not pause it.
	const auto [elapsed, inner_calls] = run_nested("spins_100ms", 0.5f);
	REQUIRE(inner_calls >= 3);
	REQUIRE(inner_calls <= 10);
	REQUIRE(elapsed < std::chrono::milliseconds(1500));
	REQUIRE(thread_timer_is_quiet());
}

TEST_CASE("Nested run is bounded by the outer timeout", "[Timeout]")
{
	// The inner VM never returns, and its own timeout (4s) is longer
	// than what remains of the outer one (0.3s).
	const auto [elapsed, inner_calls] = run_nested("loops_forever", 0.3f);
	REQUIRE(inner_calls == 1);
	REQUIRE(elapsed < std::chrono::milliseconds(1500));
	REQUIRE(thread_timer_is_quiet());
}
