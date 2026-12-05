/*

   nsjail - atomic, versioned state for signal handling
   -----------------------------------------

   Copyright 2026 Google Inc. All Rights Reserved.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

#ifndef NS_SIGNAL_STATE_H
#define NS_SIGNAL_STATE_H

#include <signal.h>
#include <stdint.h>

#include <atomic>
#include <cstddef>
#include <sched.h>
#include <type_traits>
#include <utility>

namespace nsjail {

/* Build a sigset_t containing the signals in [signals, signals + count). */
inline sigset_t makeSignalMask(const int* signals, std::size_t count) {
	sigset_t mask;
	sigemptyset(&mask);
	for (std::size_t i = 0; i < count; ++i) {
		sigaddset(&mask, signals[i]);
	}
	return mask;
}

/*
 * RAII masking window: the listed signals are blocked for the calling thread
 * for the lifetime of the object.
 *
 * This is the "masking window" half of signal-handling atomicity. While a
 * state update runs inside the window, delivery of the managed signals is
 * deferred until the previous mask is restored, so a signal handler can never
 * interrupt a half-applied update on the updating thread.
 */
class SignalMaskWindow {
public:
	SignalMaskWindow(const int* signals, std::size_t count)
	    : SignalMaskWindow(makeSignalMask(signals, count)) {}

	explicit SignalMaskWindow(const sigset_t& mask) {
		if (sigprocmask(SIG_BLOCK, &mask, &previous_) == 0) {
			active_ = true;
		}
	}

	~SignalMaskWindow() {
		if (active_) {
			sigprocmask(SIG_SETMASK, &previous_, nullptr);
		}
	}

	SignalMaskWindow(const SignalMaskWindow&) = delete;
	SignalMaskWindow& operator=(const SignalMaskWindow&) = delete;
	SignalMaskWindow(SignalMaskWindow&&) = delete;
	SignalMaskWindow& operator=(SignalMaskWindow&&) = delete;

	bool active() const { return active_; }

private:
	sigset_t previous_{};
	bool active_ = false;
};

/*
 * VersionedState<T> -- the required "state / version / updating flag" triad.
 *
 * The structure is a seqlock-style versioned record with a single writer:
 *   1. beginUpdate() sets `updating` and advances `version` to an odd value.
 *   2. the `state` payload is mutated (possibly in several fields).
 *   3. commitUpdate() advances `version` back to an even value (release) and
 *      clears `updating`.
 *
 * The read path (tryRead()/snapshot()) validates the version before and after
 * copying the payload and rejects an odd version, the updating flag, or a
 * version change during the copy. snapshot() retries until a consistent copy is
 * obtained, so callers never read a half-updated structure. Version checks are
 * equality checks on uint32_t, which stay correct across wraparound.
 *
 * T must be trivially copyable (a plain POD snapshot).
 */
template <typename T>
class VersionedState {
	static_assert(std::is_trivially_copyable_v<T>,
	    "VersionedState payload must be trivially copyable");

public:
	struct Snapshot {
		T value{};
		uint32_t version = 0;
		bool stable = false;
		unsigned attempts = 0;
	};

	/* The state-version-updating-flag triad. `state` is touched through
	 * update()/UpdateGuard rather than directly by readers. */
	T state{};
	std::atomic<uint32_t> version{0};
	std::atomic<bool> updating{false};

	VersionedState() = default;

	uint32_t currentVersion() const { return version.load(std::memory_order_acquire); }
	bool isUpdating() const { return updating.load(std::memory_order_acquire); }

	/*
	 * One validation-guarded read. Returns false when the record is mid-update
	 * or the version moves while copying; `out` is left untouched on failure.
	 * Only atomic loads and a trivial copy are used, so this is safe to call
	 * from a signal handler (never blocks, never allocates).
	 */
	bool tryRead(T& out, uint32_t& observedVersion) const {
		const uint32_t before = version.load(std::memory_order_acquire);
		if (updating.load(std::memory_order_acquire) || (before & 1U) != 0U) {
			return false;
		}
		T copy = state;
		const uint32_t after = version.load(std::memory_order_acquire);
		if (updating.load(std::memory_order_acquire) || (after & 1U) != 0U ||
		    after != before) {
			return false;
		}
		out = copy;
		observedVersion = after;
		return true;
	}

	/* Read path with version validation and retry. The uncontended case is a
	 * single successful tryRead(). */
	Snapshot snapshot() const {
		Snapshot result;
		for (unsigned attempt = 1;; ++attempt) {
			uint32_t observed = 0;
			T copy{};
			if (tryRead(copy, observed)) {
				result.value = copy;
				result.version = observed;
				result.stable = true;
				result.attempts = attempt;
				return result;
			}
			result.attempts = attempt + 1;
			if ((attempt & 63U) == 0U) {
				sched_yield();
			}
		}
	}

	T read() const { return snapshot().value; }

	/* Processing-time consistency check: is `observedVersion` still the
	 * committed, stable revision? */
	bool isConsistent(uint32_t observedVersion) const {
		return !updating.load(std::memory_order_acquire) &&
		       currentVersion() == observedVersion && ((observedVersion & 1U) == 0U);
	}

	void beginUpdate() {
		updating.store(true, std::memory_order_release);
		version.fetch_add(1U, std::memory_order_acq_rel);
	}

	void commitUpdate() {
		version.fetch_add(1U, std::memory_order_release);
		updating.store(false, std::memory_order_release);
	}

	/* RAII writer: beginUpdate() on construction, commitUpdate() on
	 * destruction. */
	class UpdateGuard {
	public:
		explicit UpdateGuard(VersionedState& owner) : owner_(owner) { owner_.beginUpdate(); }
		~UpdateGuard() { owner_.commitUpdate(); }
		UpdateGuard(const UpdateGuard&) = delete;
		UpdateGuard& operator=(const UpdateGuard&) = delete;

	private:
		VersionedState& owner_;
	};

	/* Apply mutate(T&) under the version protocol. */
	template <typename Mutator>
	void update(Mutator&& mutate) {
		UpdateGuard guard(*this);
		mutate(state);
	}

	/* Apply mutate(T&) under the version protocol plus a signal masking
	 * window (blockedSignals for the calling thread). */
	template <typename Mutator>
	void update(Mutator&& mutate, const sigset_t& blockedSignals) {
		SignalMaskWindow window(blockedSignals);
		UpdateGuard guard(*this);
		mutate(state);
	}

	template <typename Mutator>
	void updateSignals(Mutator&& mutate, const int* signals, std::size_t count) {
		update(std::forward<Mutator>(mutate), makeSignalMask(signals, count));
	}

	struct ProcessResult {
		bool processed = false;
		unsigned attempts = 0;
		uint32_t version = 0;
	};

	/*
	 * Processing-path consistency protocol: take a validated snapshot, run
	 * action(const T&) against the snapshot copy (the actual "handling" work),
	 * then re-validate the version. If an update landed while the action was
	 * running ("update again during signal handling"), the cycle retries with
	 * a fresh snapshot until the processed data is known to be consistent.
	 */
	template <typename Action>
	ProcessResult processChecked(Action&& action, unsigned maxAttempts = 32U) {
		ProcessResult result;
		for (unsigned attempt = 1; attempt <= maxAttempts; ++attempt) {
			Snapshot snap = snapshot();
			action(snap.value);
			if (isConsistent(snap.version)) {
				result.processed = true;
				result.attempts = attempt;
				result.version = snap.version;
				return result;
			}
			result.attempts = attempt;
		}
		result.version = currentVersion();
		return result;
	}

	/* Test hook: set the version counter directly (wraparound boundary tests
	 * place it next to UINT32_MAX instead of replaying 2^32 updates). Only
	 * call while no update is in progress. */
	void forceVersionForTesting(uint32_t value) {
		version.store(value, std::memory_order_release);
	}
};

/*
 * SignalStateData is the concrete nsjail signal payload carried by
 * VersionedState. It is a plain POD so the seqlock snapshot copy is trivial.
 */
struct SignalStateData {
	int fatal_signal = 0; /* latest fatal-class signal; 0 means none pending */
	bool show_proc = false; /* SIGUSR1/SIGQUIT process-listing request */
	uint64_t total_delivered = 0; /* managed signals that reached the handler */
	uint64_t fatal_delivered = 0; /* fatal-class deliveries */
	uint64_t show_delivered = 0; /* show-proc-class deliveries */
	static constexpr std::size_t kHistoryCapacity = 16;
	int history[kHistoryCapacity] = {}; /* ring of recent signal numbers */
	uint64_t history_head = 0; /* monotonic record count */
};

inline bool isFatalSignal(int sig) {
	return sig == SIGINT || sig == SIGTERM;
}

inline bool isShowProcSignal(int sig) {
	return sig == SIGUSR1 || sig == SIGQUIT;
}

inline bool isIgnoredSignal(int sig) {
	return sig == SIGALRM || sig == SIGCHLD || sig == SIGPIPE;
}

/*
 * Async-signal-safe inbox written by the sigaction trampoline. It uses only
 * lock-free atomics; the structured VersionedState is published by normal
 * context code through SignalState::drain() inside a masking window.
 */
class SignalInbox {
public:
	void record(int sig) noexcept {
		total_.fetch_add(1U, std::memory_order_relaxed);
		if (isFatalSignal(sig)) {
			last_fatal_.store(sig, std::memory_order_relaxed);
			fatal_count_.fetch_add(1U, std::memory_order_relaxed);
		} else if (isShowProcSignal(sig)) {
			show_pending_.store(true, std::memory_order_relaxed);
			show_count_.fetch_add(1U, std::memory_order_relaxed);
		}
		const uint64_t index = history_count_.fetch_add(1U, std::memory_order_relaxed);
		history_[index % SignalStateData::kHistoryCapacity].store(sig,
		    std::memory_order_relaxed);
	}

	int takeLastFatal() { return last_fatal_.exchange(0, std::memory_order_acq_rel); }
	bool takeShowPending() {
		return show_pending_.exchange(false, std::memory_order_acq_rel);
	}

	uint64_t total() const { return total_.load(std::memory_order_relaxed); }
	uint64_t fatalCount() const { return fatal_count_.load(std::memory_order_relaxed); }
	uint64_t showCount() const { return show_count_.load(std::memory_order_relaxed); }
	uint64_t historyCount() const { return history_count_.load(std::memory_order_relaxed); }
	int historyAt(std::size_t index) const {
		return history_[index].load(std::memory_order_relaxed);
	}
	bool hasPending() const {
		return last_fatal_.load(std::memory_order_relaxed) != 0 ||
		       show_pending_.load(std::memory_order_relaxed);
	}

private:
	std::atomic<int> last_fatal_{0};
	std::atomic<bool> show_pending_{false};
	std::atomic<uint64_t> total_{0};
	std::atomic<uint64_t> fatal_count_{0};
	std::atomic<uint64_t> show_count_{0};
	std::atomic<uint64_t> history_count_{0};
	std::atomic<int> history_[SignalStateData::kHistoryCapacity]{};
};

/*
 * SignalState owns the versioned signal state used by nsjail's main loops.
 * The signal handler only feeds the async-signal-safe inbox; drain() folds the
 * inbox into the VersionedState triad under a masking window, and every main
 * loop read goes through the version-validated snapshot path.
 */
class SignalState {
public:
	static SignalState& Instance() {
		static SignalState instance;
		return instance;
	}

	SignalState() = default;

	VersionedState<SignalStateData>& versioned() { return versioned_; }
	const VersionedState<SignalStateData>& versioned() const { return versioned_; }

	uint64_t inboxTotal() const { return inbox_.total(); }
	bool hasPendingSignal() const { return inbox_.hasPending(); }

	/* Async-signal-safe sigaction entry point. */
	void onSignal(int sig) noexcept {
		if (isIgnoredSignal(sig)) {
			return;
		}
		inbox_.record(sig);
	}

	static void signalTrampoline(int sig) { Instance().onSignal(sig); }

	/*
	 * Install handlers for [signals, signals+count). The sigaction mask lists
	 * every managed signal, so while a managed handler runs, other managed
	 * signals are blocked on that thread (handler-level masking; consecutive
	 * signals are serialized instead of nesting on the state).
	 */
	bool installHandlers(const int* signals, std::size_t count,
	    void (*handler)(int) = &SignalState::signalTrampoline) {
		struct sigaction sa;
		sigemptyset(&sa.sa_mask);
		for (std::size_t i = 0; i < count; ++i) {
			sigaddset(&sa.sa_mask, signals[i]);
		}
		sa.sa_handler = handler;
		sa.sa_flags = 0;
		sa.sa_restorer = nullptr;
		bool ok = true;
		for (std::size_t i = 0; i < count; ++i) {
			if (sigaction(signals[i], &sa, nullptr) == -1) {
				ok = false;
			}
		}
		return ok;
	}

	/*
	 * Fold inbox events into the versioned state. The fold runs inside a
	 * masking window for maskSignals so no managed handler on this thread can
	 * race the publish; returns a validated snapshot of the new state.
	 */
	SignalStateData drain(const int* maskSignals = nullptr, std::size_t maskCount = 0) {
		const sigset_t mask = maskSignals != nullptr ? makeSignalMask(maskSignals, maskCount)
						     : sigset_t{};
		SignalMaskWindow window(mask);

		const int fatal = inbox_.takeLastFatal();
		const bool show = inbox_.takeShowPending();
		const uint64_t total = inbox_.total();
		const uint64_t fatalCount = inbox_.fatalCount();
		const uint64_t showCount = inbox_.showCount();
		const uint64_t historyHead = inbox_.historyCount();
		int history[SignalStateData::kHistoryCapacity];
		for (std::size_t i = 0; i < SignalStateData::kHistoryCapacity; ++i) {
			history[i] = inbox_.historyAt(i);
		}

		versioned_.update([&](SignalStateData& data) {
			data.fatal_signal = fatal;
			data.show_proc = show;
			data.total_delivered = total;
			data.fatal_delivered = fatalCount;
			data.show_delivered = showCount;
			data.history_head = historyHead;
			for (std::size_t i = 0; i < SignalStateData::kHistoryCapacity; ++i) {
				data.history[i] = history[i];
			}
		});
		return versioned_.read();
	}

	/* Version-validated snapshot of the current signal state. */
	SignalStateData snapshot() const { return versioned_.read(); }

	void clearShowProc() {
		versioned_.update([](SignalStateData& data) { data.show_proc = false; });
	}

private:
	VersionedState<SignalStateData> versioned_;
	SignalInbox inbox_;
};

}  // namespace nsjail

#endif /* NS_SIGNAL_STATE_H */
