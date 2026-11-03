#pragma once
#include "common.hpp"
#include "forward.hpp"
#include <mutex>
#include <time.h>

namespace tinykvm
{
	struct Machine;

	struct vCPU
	{
		void init(int kvm_vcpu_id, int guest_cpu_index, Machine&, const MachineOptions&);
		void smp_init(int id, Machine &);
		void deinit();
#if !defined(TINYKVM_ARCH_ARM64)
		/* Releases the shadow registers of a vCPU that never became mapped.
		   deinit() is only reached from ~Machine, which is never run for a
		   constructor that threw after vCPU init (eg. a fork that ran out of
		   working memory in setup_cow_mode). */
		~vCPU();
#endif
		tinykvm_regs& registers();
		const tinykvm_regs& registers() const;
		void set_registers(const struct tinykvm_regs &);
#if defined(TINYKVM_ARCH_ARM64)
		void flush_registers() const;
		void invalidate_register_cache() const;
#endif
		tinykvm_fpuregs fpu_registers() const;
		void set_fpu_registers(const struct tinykvm_fpuregs &);
		const struct kvm_sregs& get_special_registers() const;
		struct kvm_sregs& get_special_registers();
		void set_special_registers(const struct kvm_sregs &);

		void run(uint32_t tix);
		long run_once();
		void stop() { stopped = true; }
		std::string_view io_data() const;

		bool is_usermode() const;
		bool is_kernelmode() const;
		void enter_usermode();
		/* ARM64: build a resumable EL0 usermode register frame from a vCPU
		   parked inside a syscall handler (PC<-ELR_EL1, SP<-SP_EL0, pstate=EL0T,
		   GP regs kept). Call from within the handler, before the run loop
		   returns, while x0..x30 are still the user's pristine values. */
		tinykvm_regs usermode_frame_from_syscall() const;

		void print_registers() const;
		void handle_exception(uint64_t intr);
		unsigned exception_extra_offset(uint8_t intr);
		void decrement_smp_count();

		auto& machine() { return *m_machine; }
		const auto& machine() const { return *m_machine; }
		void set_machine(Machine* m) { m_machine = m; }
		void set_original_machine(Machine* m) {
			this->m_original_machine = m;
		}
		Machine* original_machine() const { return this->m_original_machine; }

		void set_vcpu_table_at(unsigned index, int value);
		bool timed_out() const;

		int fd = -1;
		/* The KVM_CREATE_VCPU argument. Unique within one struct kvm — under
		   VM pooling many machines share a VM, so this is group-unique and
		   carries no guest-visible meaning. */
		int kvm_vcpu_id = 0;
		/* The guest-visible CPU index: PerVCPUTable slot, SMP TSS/IST math.
		   0 for every machine's main vCPU (incl. pooled forks); 1..k for a
		   machine's own SMP vCPUs. */
		int guest_cpu_index = 0;
		bool stopped = true;
		bool m_permanent_remote_connected = false;
		uint8_t current_exception = 0;
		/* The execution timeout (ms) of the current run, or 0 if none. */
		uint32_t timer_ticks = 0;
		uint64_t last_fault_address = 0;
		uint64_t remote_return_address = 0;
		uint64_t remote_original_tls_base = 0;
		std::mutex* remote_serializer = nullptr;

	private:
		/* Arms the execution timeout of one run() on the calling thread's
		   timer, and restores the enclosing state when it goes out of scope.
		   Everything that has to be restored lives here, per run() call, so
		   that runs can nest: on another vCPU (a syscall handler running
		   another VM), or on the same vCPU (remote resume). Implemented in
		   machine.cpp, next to the thread timer, for both backends. */
		struct RunTimer {
			RunTimer(vCPU&, uint32_t ticks);
			~RunTimer();
			RunTimer(const RunTimer&) = delete;
			RunTimer& operator=(const RunTimer&) = delete;
		private:
			vCPU& m_cpu;
			const uint32_t m_prev_ticks;
			const struct timespec m_prev_deadline;
			const uint32_t m_prev_thread_ticks;
			bool m_armed = false;
		};

#if !defined(TINYKVM_ARCH_ARM64)
		/* Map kvm_run now, if it isn't already. Called on the run path only:
		   see lazily_map_kvm_run(). */
		void ensure_kvm_run() {
			if (UNLIKELY(this->kvm_run == nullptr))
				this->lazily_map_kvm_run();
		}
		void lazily_map_kvm_run();
		void map_kvm_run();
#endif

		struct kvm_run* kvm_run = nullptr;
		Machine* m_machine = nullptr;
		Machine* m_original_machine = nullptr;
#if defined(TINYKVM_ARCH_ARM64)
		mutable tinykvm_regs m_cached_regs {};
		mutable bool m_regs_cached = false;
		mutable bool m_regs_dirty = false;
#else
		/* Canonical userspace register storage. It points into the shadow
		   below while a lazily mapped fork is unmapped, and into the mmap'ed
		   kvm_run->s.regs from the first run onwards. */
		struct kvm_regs*  m_regs = nullptr;
		struct kvm_sregs* m_sregs = nullptr;
		/* Shadow registers, owned while kvm_run is unmapped, and the
		   KVM_SYNC_X86_* bits to hand to KVM when the mapping appears. */
		void* m_shadow_regs = nullptr;
		uint32_t m_shadow_dirty_regs = 0;
		bool m_initialized = false;
#endif

		uint64_t vcpu_table_addr() const noexcept;
	};

} // namespace tinykvm
