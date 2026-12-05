/*

   nsjail - tests for atomic, versioned signal state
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

/*
 * Boundary coverage for the signal-state atomicity work:
 *   B1: a signal arrives while a state update is in progress
 *       (masking window defers delivery; version check rejects torn reads).
 *   B2: two consecutive signals (distinct and repeated) are both accounted for.
 *   B3: another update lands while signal processing is running
 *       (processing-time consistency check retries with a fresh snapshot).
 *   B4: the uint32 version counter wraps around UINT32_MAX.
 * Plus a multithreaded seqlock stress and the 100k-read <= 100 ms gate.
 */

#include "signal_state.h"

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <thread>
#include <vector>

namespace {

#define CHECK(cond)                                                                           \
	do {                                                                                      \
		if (!(cond)) {                                                                       \
			std::printf("  CHECK failed: %s (%s:%d)\n", #cond, __FILE__, __LINE__);      \
			return 1;                                                                       \
		}                                                                                    \
	} while (0)

struct Pair {
	int x = 0;
	int y = 0;
};

double elapsedMs(const std::chrono::steady_clock::time_point& start) {
	return std::chrono::duration<double, std::milli>(
	    std::chrono::steady_clock::now() - start)
	    .count();
}

template <typename Predicate>
bool waitFor(Predicate pred, int timeoutMs = 2000) {
	const auto deadline =
	    std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
	while (!pred()) {
		if (std::chrono::steady_clock::now() >= deadline) {
			return pred();
		}
		usleep(1000);
	}
	return true;
}

void installHandler(int sig, void (*handler)(int), const int* maskSigs, std::size_t count) {
	struct sigaction sa;
	sigemptyset(&sa.sa_mask);
	for (std::size_t i = 0; i < count; ++i) {
		sigaddset(&sa.sa_mask, maskSigs[i]);
	}
	sa.sa_handler = handler;
	sa.sa_flags = 0;
	sa.sa_restorer = nullptr;
	sigaction(sig, &sa, nullptr);
}

/* ---------- Basic triad / read-path version validation ---------- */

int testVersionedBasics() {
	nsjail::VersionedState<Pair> vs;

	auto initial = vs.snapshot();
	CHECK(initial.stable);
	CHECK(initial.version == 0);
	CHECK(initial.attempts == 1);
	CHECK(initial.value.x == 0 && initial.value.y == 0);
	CHECK(vs.isConsistent(initial.version));
	CHECK(!vs.isUpdating());

	vs.update([](Pair& p) {
		p.x = 1;
		p.y = 1;
	});

	auto after = vs.snapshot();
	CHECK(after.stable);
	CHECK(after.version == 2); /* begin: 0->1 odd, commit: 1->2 even */
	CHECK(after.value.x == 1 && after.value.y == 1);
	CHECK(vs.isConsistent(after.version));
	CHECK(!vs.isConsistent(initial.version)); /* old snapshot is stale */

	Pair direct{};
	uint32_t observed = 0;
	CHECK(vs.tryRead(direct, observed));
	CHECK(observed == 2);
	CHECK(direct.x == 1 && direct.y == 1);

	int processedValue = 0;
	auto result = vs.processChecked([&](const Pair& p) { processedValue = p.x; });
	CHECK(result.processed);
	CHECK(result.attempts == 1);
	CHECK(result.version == 2);
	CHECK(processedValue == 1);

	/* UpdateGuard drives the same begin/commit protocol explicitly. */
	{
		nsjail::VersionedState<Pair>::UpdateGuard guard(vs);
		CHECK(vs.isUpdating());
		CHECK((vs.currentVersion() & 1U) != 0U);
		Pair rejected{};
		uint32_t v = 0;
		CHECK(!vs.tryRead(rejected, v));
	}
	CHECK(!vs.isUpdating());
	CHECK(vs.currentVersion() == 4);
	return 0;
}

/* ---------- B1a: signal arrives inside the masking window ---------- */

nsjail::VersionedState<Pair>* g_b1MaskedVs = nullptr;
std::atomic<int> g_b1MaskedCalls{0};
std::atomic<int> g_b1MaskedStable{0};
std::atomic<int> g_b1MaskedVersion{0};
std::atomic<int> g_b1MaskedValueX{0};

void b1MaskedHandler(int sig) {
	(void)sig;
	g_b1MaskedCalls.fetch_add(1, std::memory_order_relaxed);
	if (g_b1MaskedVs == nullptr) {
		return;
	}
	/* The handler itself reads through the validated snapshot path. */
	auto snap = g_b1MaskedVs->snapshot();
	if (snap.stable) {
		g_b1MaskedStable.fetch_add(1, std::memory_order_relaxed);
	}
	g_b1MaskedVersion.store(static_cast<int>(snap.version), std::memory_order_relaxed);
	g_b1MaskedValueX.store(snap.value.x, std::memory_order_relaxed);
}

int testSignalDuringUpdateMaskedWindow() {
	nsjail::VersionedState<Pair> vs;
	vs.update([](Pair& p) {
		p.x = 1;
		p.y = 1;
	}); /* revision 2 */

	g_b1MaskedVs = &vs;
	g_b1MaskedCalls.store(0);
	g_b1MaskedStable.store(0);
	g_b1MaskedVersion.store(0);
	g_b1MaskedValueX.store(0);
	const int usr1Sig[] = {SIGUSR1};
	installHandler(SIGUSR1, b1MaskedHandler, usr1Sig, 1);

	int pendingWhileMasked = 0;
	vs.updateSignals(
	    [&](Pair& p) {
			/* The window blocks SIGUSR1 for this thread, so the signal is
			 * raised into the pending queue and the handler cannot run
			 * mid-update. */
			raise(SIGUSR1);
			sigset_t pending;
			sigemptyset(&pending);
			if (sigpending(&pending) == 0 && sigismember(&pending, SIGUSR1) == 1) {
				pendingWhileMasked = 1;
			}
			usleep(30000); /* widen the half-updated window */
			p.x = 42;
			p.y = 42;
	    },
	    usr1Sig, 1);

	CHECK(pendingWhileMasked == 1); /* masking window actually deferred delivery */
	CHECK(waitFor([] { return g_b1MaskedCalls.load() == 1; }));
	CHECK(g_b1MaskedCalls.load() == 1); /* delivered exactly once after unmask */
	CHECK(g_b1MaskedStable.load() == 1); /* handler got a validated snapshot */
	CHECK(g_b1MaskedVersion.load() == 4); /* second committed revision */
	CHECK(g_b1MaskedValueX.load() == 42);

	auto finalSnap = vs.snapshot();
	CHECK(finalSnap.stable);
	CHECK(finalSnap.version == 4);
	CHECK(finalSnap.value.x == 42 && finalSnap.value.y == 42);
	g_b1MaskedVs = nullptr;
	return 0;
}

/* ---------- B1b: without the mask, version check rejects the torn read ---------- */

nsjail::VersionedState<Pair>* g_b1TornVs = nullptr;
std::atomic<int> g_b1TornRejected{0};
std::atomic<int> g_b1TornAccepted{0};

void b1TornHandler(int sig) {
	(void)sig;
	Pair snapshot{};
	uint32_t version = 0;
	if (g_b1TornVs != nullptr && g_b1TornVs->tryRead(snapshot, version)) {
		g_b1TornAccepted.fetch_add(1, std::memory_order_relaxed);
	} else {
		g_b1TornRejected.fetch_add(1, std::memory_order_relaxed);
	}
}

int testSignalDuringUpdateVersionReject() {
	nsjail::VersionedState<Pair> vs; /* revision 0 */
	g_b1TornVs = &vs;
	g_b1TornRejected.store(0);
	g_b1TornAccepted.store(0);
	const int usr1Sig[] = {SIGUSR1};
	installHandler(SIGUSR1, b1TornHandler, usr1Sig, 1);

	vs.update([](Pair& p) {
		p.x = 7; /* half-updated: x is new, y is still 0, version is odd */
		raise(SIGUSR1); /* unmasked: handler runs immediately, inside the update */
		p.y = 7;
	});

	CHECK(g_b1TornRejected.load() == 1); /* read-path version validation fired */
	CHECK(g_b1TornAccepted.load() == 0); /* no torn snapshot was consumed */

	auto snap = vs.snapshot();
	CHECK(snap.stable);
	CHECK(snap.version == 2);
	CHECK(snap.value.x == 7 && snap.value.y == 7);
	g_b1TornVs = nullptr;
	return 0;
}

/* ---------- B2: two consecutive signals ---------- */

nsjail::SignalState* g_b2State = nullptr;

void b2Trampoline(int sig) {
	if (g_b2State != nullptr) {
		g_b2State->onSignal(sig);
	}
}

int testConsecutiveSignals() {
	/* End-to-end path through the process-global facade used by nsjail.cc. */
	nsjail::SignalState& global = nsjail::SignalState::Instance();
	const int allSigs[] = {SIGUSR1, SIGQUIT, SIGTERM, SIGINT};
	CHECK(global.installHandlers(allSigs, sizeof(allSigs) / sizeof(allSigs[0])));
	raise(SIGUSR1);
	CHECK(waitFor([&] { return global.inboxTotal() >= 1; }));
	auto globalData = global.drain(allSigs, sizeof(allSigs) / sizeof(allSigs[0]));
	CHECK(globalData.show_proc);
	CHECK(globalData.show_delivered >= 1);

	/* Two distinct signals raised while blocked: both stay pending and are
	 * delivered consecutively when the masking window is restored. */
	nsjail::SignalState first;
	g_b2State = &first;
	const int showSigs[] = {SIGUSR1, SIGQUIT};
	installHandler(SIGUSR1, b2Trampoline, showSigs, 2);
	installHandler(SIGQUIT, b2Trampoline, showSigs, 2);
	{
		nsjail::SignalMaskWindow window(showSigs, sizeof(showSigs) / sizeof(showSigs[0]));
		raise(SIGUSR1);
		raise(SIGQUIT);
		sigset_t pending;
		sigemptyset(&pending);
		CHECK(sigpending(&pending) == 0);
		CHECK(sigismember(&pending, SIGUSR1) == 1);
		CHECK(sigismember(&pending, SIGQUIT) == 1);
	}
	CHECK(waitFor([&] { return first.inboxTotal() == 2; }));
	auto data = first.drain(showSigs, sizeof(showSigs) / sizeof(showSigs[0]));
	CHECK(data.total_delivered == 2);
	CHECK(data.show_delivered == 2);
	CHECK(data.show_proc);
	CHECK(data.history_head == 2);
	bool seenUsr1 = false;
	bool seenQuit = false;
	for (std::size_t i = 0; i < nsjail::SignalStateData::kHistoryCapacity; ++i) {
		if (data.history[i] == SIGUSR1) {
			seenUsr1 = true;
		}
		if (data.history[i] == SIGQUIT) {
			seenQuit = true;
		}
	}
	CHECK(seenUsr1 && seenQuit);
	auto snap = first.versioned().snapshot();
	CHECK(snap.stable && snap.value.show_proc);

	/* The same signal twice in a row is counted twice (standard signals do
	 * not coalesce through the lock-free inbox counters). */
	nsjail::SignalState repeated;
	g_b2State = &repeated;
	const int usr1Only[] = {SIGUSR1};
	installHandler(SIGUSR1, b2Trampoline, usr1Only, 1);
	raise(SIGUSR1);
	raise(SIGUSR1);
	CHECK(waitFor([&] { return repeated.inboxTotal() == 2; }));
	auto repeatedData = repeated.drain(usr1Only, 1);
	CHECK(repeatedData.show_delivered == 2);
	CHECK(repeatedData.show_proc);
	/* Draining again with no new edge must not resurrect the old request. */
	auto emptyDrain = repeated.drain(usr1Only, 1);
	CHECK(!emptyDrain.show_proc);

	/* Fatal pair in deterministic raise order: last fatal wins, matching the
	 * historical sigFatal = sig semantics, while both are counted/history. */
	nsjail::SignalState fatal;
	g_b2State = &fatal;
	const int fatalSigs[] = {SIGTERM, SIGINT};
	installHandler(SIGTERM, b2Trampoline, fatalSigs, 2);
	installHandler(SIGINT, b2Trampoline, fatalSigs, 2);
	raise(SIGTERM);
	raise(SIGINT);
	CHECK(waitFor([&] { return fatal.inboxTotal() == 2; }));
	auto fatalData = fatal.drain(fatalSigs, 2);
	CHECK(fatalData.fatal_delivered == 2);
	CHECK(fatalData.fatal_signal == SIGINT);
	bool seenTerm = false;
	bool seenInt = false;
	for (std::size_t i = 0; i < nsjail::SignalStateData::kHistoryCapacity; ++i) {
		if (fatalData.history[i] == SIGTERM) {
			seenTerm = true;
		}
		if (fatalData.history[i] == SIGINT) {
			seenInt = true;
		}
	}
	CHECK(seenTerm && seenInt);
	CHECK(fatal.versioned().snapshot().stable);

	g_b2State = nullptr;
	return 0;
}

/* ---------- B3: update again during signal processing ---------- */

int testUpdateDuringProcessingChecked() {
	nsjail::VersionedState<Pair> vs;
	vs.update([](Pair& p) {
		p.x = 1;
		p.y = 1;
	}); /* revision 2 */

	int actionCalls = 0;
	int processedX = -1;
	auto result = vs.processChecked([&](const Pair& snapshot) {
		processedX = snapshot.x; /* handling work on the snapshot copy */
		if (actionCalls == 0) {
			/* A new state update commits while this handling is in flight. */
			vs.update([](Pair& p) {
				p.x = 2;
				p.y = 2;
			});
		}
		++actionCalls;
	});

	CHECK(result.processed);
	CHECK(result.attempts == 2); /* first snapshot failed the post-work check */
	CHECK(actionCalls == 2);
	CHECK(processedX == 2); /* the final handled data is the new consistent state */

	auto finalSnap = vs.snapshot();
	CHECK(finalSnap.stable);
	CHECK(finalSnap.version == 4);
	CHECK(finalSnap.value.x == 2 && finalSnap.value.y == 2);
	return 0;
}

int testUpdateDuringProcessingThreaded() {
	nsjail::VersionedState<Pair> vs;
	vs.update([](Pair& p) {
		p.x = 1;
		p.y = 1;
	});
	std::atomic<int> driftDetected{0};
	std::atomic<bool> processorHasSnapshot{false};
	std::atomic<bool> updateCommitted{false};

	std::thread updater([&]() {
		/* Wait until the processor holds its snapshot (inside handling). */
		while (!processorHasSnapshot.load(std::memory_order_acquire)) {
			usleep(1000);
		}
		vs.update([](Pair& p) {
			p.x = 99;
			p.y = 99;
		});
		updateCommitted.store(true, std::memory_order_release);
	});

	/* Processing function: snapshot, do "work", then validate consistency. */
	auto snapshot = vs.snapshot();
	CHECK(snapshot.value.x == 1);
	processorHasSnapshot.store(true, std::memory_order_release);
	CHECK(waitFor([&] { return updateCommitted.load(std::memory_order_acquire); }, 5000));
	if (!vs.isConsistent(snapshot.version)) {
		driftDetected.store(1, std::memory_order_relaxed);
	}
	auto refreshed = vs.snapshot();
	CHECK(refreshed.stable);
	CHECK(refreshed.value.x == 99 && refreshed.value.y == 99);

	updater.join();
	CHECK(driftDetected.load() == 1); /* processing-time check caught the update */
	CHECK(updateCommitted.load());
	return 0;
}

/* ---------- B4: version wraparound ---------- */

int testVersionWraparound() {
	nsjail::VersionedState<Pair> vs;

	/* Park the even stable revision immediately before the uint32 wrap. */
	vs.forceVersionForTesting(UINT32_MAX - 1U); /* 0xFFFFFFFE */
	const uint32_t preWrapVersion = vs.currentVersion();
	CHECK(preWrapVersion == UINT32_MAX - 1U);
	CHECK(vs.isConsistent(preWrapVersion));

	vs.update([](Pair& p) {
		p.x = 1;
		p.y = 1;
	}); /* begin -> 0xFFFFFFFF (odd), commit -> 0x00000000 */

	auto wrapped = vs.snapshot();
	CHECK(wrapped.stable);
	CHECK(wrapped.version == 0U);
	CHECK(wrapped.value.x == 1 && wrapped.value.y == 1);
	/* Equality-based validation detects the move across the wrap boundary. */
	CHECK(!vs.isConsistent(preWrapVersion));
	CHECK(vs.isConsistent(0U));

	/* Keep crossing the wrap: revisions advance 2, 4, 6 with coherent data. */
	for (int value = 2; value <= 4; ++value) {
		vs.update([value](Pair& p) {
			p.x = value;
			p.y = value;
		});
		auto snap = vs.snapshot();
		CHECK(snap.stable);
		CHECK(snap.version == static_cast<uint32_t>(2 * (value - 1)));
		CHECK(snap.value.x == value && snap.value.y == value);
	}

	/* An in-progress update at the wrap edge is still rejected by tryRead. */
	vs.forceVersionForTesting(UINT32_MAX - 1U);
	Pair rejected{};
	uint32_t observed = 0;
	{
		nsjail::VersionedState<Pair>::UpdateGuard guard(vs);
		CHECK(vs.isUpdating());
		CHECK(!vs.tryRead(rejected, observed));
	} /* commit wraps the counter from 0xFFFFFFFF to 0 */
	auto afterGuard = vs.snapshot();
	CHECK(afterGuard.stable);
	CHECK(afterGuard.version == 0U);
	CHECK(afterGuard.value.x == 4 && afterGuard.value.y == 4);
	return 0;
}

/* ---------- Multithreaded read/write stress: no torn invariant ---------- */

int testConcurrentReadersWriters() {
	nsjail::VersionedState<Pair> vs;
	vs.update([](Pair& p) {
		p.x = 0;
		p.y = 0;
	});

	std::atomic<long> tornCount{0};
	constexpr int kReaderIterations = 200000;
	constexpr int kWriterUpdates = 50000;

	auto reader = [&]() {
		long localTorn = 0;
		for (int i = 0; i < kReaderIterations; ++i) {
			auto snap = vs.snapshot();
			if (snap.value.x != snap.value.y) {
				++localTorn;
			}
		}
		tornCount.fetch_add(localTorn, std::memory_order_relaxed);
	};

	std::thread reader1(reader);
	std::thread reader2(reader);
	std::thread reader3(reader);
	std::thread writer([&]() {
		for (int i = 1; i <= kWriterUpdates; ++i) {
			vs.update([i](Pair& p) {
				p.x = i;
				p.y = i;
			});
		}
	});

	reader1.join();
	reader2.join();
	reader3.join();
	writer.join();

	CHECK(tornCount.load() == 0);
	std::printf("  stress: %d snapshots/reader x3, %d updates, torn=%ld\n",
	    kReaderIterations, kWriterUpdates, tornCount.load());
	return 0;
}

/* ---------- Performance gate: 100,000 validated state reads <= 100 ms ---------- */

int testReadPerformance() {
	nsjail::VersionedState<nsjail::SignalStateData> state;
	state.update([](nsjail::SignalStateData& data) {
		data.fatal_signal = SIGTERM;
		data.total_delivered = 1;
		data.fatal_delivered = 1;
		for (std::size_t i = 0; i < nsjail::SignalStateData::kHistoryCapacity; ++i) {
			data.history[i] = SIGTERM;
		}
	});

	constexpr int kReads = 100000;
	uint64_t checksum = 0;
	for (int i = 0; i < 1000; ++i) { /* warmup */
		auto warm = state.snapshot();
		checksum += static_cast<uint64_t>(warm.value.fatal_signal);
	}

	/* Every full snapshot is materialized into the sink so the timed loop pays
	 * the real validated-copy cost instead of having dead fields eliminated. */
	std::vector<nsjail::SignalStateData> sink;
	sink.reserve(static_cast<std::size_t>(kReads));
	const auto start = std::chrono::steady_clock::now();
	for (int i = 0; i < kReads; ++i) {
		auto snap = state.snapshot();
		sink.push_back(snap.value);
		checksum += static_cast<uint64_t>(snap.version);
	}
	const double ms = elapsedMs(start);

	for (const auto& record : sink) {
		const unsigned char* bytes = reinterpret_cast<const unsigned char*>(&record);
		for (std::size_t i = 0; i < sizeof(nsjail::SignalStateData); ++i) {
			checksum += bytes[i];
		}
	}

	std::printf("  benchmark: %d version-validated reads in %.3f ms "
		    "(%.1f ns/read), checksum=%llu\n",
	    kReads, ms, ms * 1.0e6 / static_cast<double>(kReads),
	    static_cast<unsigned long long>(checksum));
	CHECK(ms <= 100.0);
	return 0;
}

}  // namespace

int main() {
	struct Case {
		const char* name;
		int (*fn)();
	};
	const Case cases[] = {
	    {"triad basics: state/version/updating + read validation", testVersionedBasics},
	    {"B1 signal during update: masking window defers delivery",
	     testSignalDuringUpdateMaskedWindow},
	    {"B1 signal during update: version check rejects torn read",
	     testSignalDuringUpdateVersionReject},
	    {"B2 two consecutive signals (distinct, repeated, fatal pair)",
	     testConsecutiveSignals},
	    {"B3 update during processing: processChecked retries",
	     testUpdateDuringProcessingChecked},
	    {"B3 update during processing: threaded consistency check",
	     testUpdateDuringProcessingThreaded},
	    {"B4 uint32 version wraparound", testVersionWraparound},
	    {"concurrent reader/writer seqlock stress", testConcurrentReadersWriters},
	    {"performance gate: 100k reads <= 100 ms", testReadPerformance},
	};

	int failures = 0;
	for (const Case& testCase : cases) {
		std::printf("[RUN]  %s\n", testCase.name);
		int rc = testCase.fn();
		if (rc == 0) {
			std::printf("[PASS] %s\n", testCase.name);
		} else {
			std::printf("[FAIL] %s (exit code %d)\n", testCase.name, rc);
			++failures;
		}
	}

	if (failures != 0) {
		std::printf("\n%d signal-state case(s) FAILED\n", failures);
		return 1;
	}
	std::printf("\nAll %zu signal-state cases passed\n", sizeof(cases) / sizeof(cases[0]));
	return 0;
}
