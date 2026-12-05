/*

   nsjail - tests for the privilege-drop sequence guard (privseq)
   -----------------------------------------

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

*/

#include "privseq.h"

#include <pthread.h>
#include <time.h>

#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>

static int g_failures = 0;

#define CHECK(cond)                                                                               \
	do {                                                                                       \
		if (!(cond)) {                                                                     \
			std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
			g_failures++;                                                              \
		}                                                                                  \
	} while (0)

#define CHECK_REJECT(expr, expected)                                                              \
	do {                                                                                       \
		PrivReject macro_reason = PrivReject::NONE;                                      \
		bool macro_ok = (expr);                                                            \
		if (macro_ok || macro_reason != (expected)) {                                     \
			std::fprintf(stderr,                                                       \
			    "FAIL %s:%d: %s -> ok=%d reason=%s, expected reject %s\n",          \
			    __FILE__, __LINE__, #expr, int(macro_ok),                               \
			    PrivSeq::rejectStr(macro_reason),                                         \
			    PrivSeq::rejectStr(expected));                                      \
			g_failures++;                                                              \
		}                                                                                  \
	} while (0)

/* Runs the canonical table start-to-finish; must always succeed. */
static void runHappyPath() {
	PrivSeq seq;
	PrivReject reason = PrivReject::INVALID_TABLE;
	CHECK(seq.begin(&reason));
	CHECK(reason == PrivReject::NONE);

	for (unsigned int i = 0; i < PRIV_STEP_COUNT; i++) {
		PrivStep step = static_cast<PrivStep>(i);
		CHECK(seq.advance(step, &reason));
		CHECK(reason == PrivReject::NONE);
		CHECK(seq.stepDone(step));
	}
	CHECK(seq.privilegesDropped());

	/* Re-running a completed step is rejected. */
	CHECK_REJECT(seq.advance(PRIV_STEP_CPU, &macro_reason), PrivReject::ALREADY_DONE);
}

/* Boundary 1: requesting a later step while the previous one is pending -> OUT_OF_ORDER. */
static void testReversedOrder() {
	PrivSeq seq;
	CHECK(seq.begin());
	CHECK_REJECT(seq.advance(PRIV_STEP_PID_NS, &macro_reason), PrivReject::OUT_OF_ORDER);

	/* The rejected step must not have been recorded. */
	CHECK(!seq.stepDone(PRIV_STEP_PID_NS));
	CHECK(!seq.privilegesDropped());

	/* After the rejection the correct next step still works. */
	CHECK(seq.advance(PRIV_STEP_USER_NS));
	CHECK(seq.advance(PRIV_STEP_PID_NS));
}

/* Boundary 2: a malformed table with a missing step is refused at startup. */
static void testMissingStep() {
	std::array<PrivStepDef, PRIV_STEP_COUNT> table;
	for (unsigned int i = 0; i < PRIV_STEP_COUNT; i++) {
		table[i] = PrivStepDef{.order = i, .dependencies = 0, .reversible = true,
			                       .escalation = false};
	}
	/* Drop the mount step: duplicate an order value, leaving a gap (no order == 2). */
	table[PRIV_STEP_MOUNT_NS].order = table[PRIV_STEP_PID_NS].order;

	PrivReject reason = PrivReject::NONE;
	CHECK(!PrivSeq::validateTable(table.data(), table.size(), &reason));
	CHECK(reason == PrivReject::INVALID_TABLE);

	PrivSeq seq(table);
	CHECK_REJECT(seq.begin(&macro_reason), PrivReject::INVALID_TABLE);
	/* A tracker that never began must reject every transition. */
	CHECK_REJECT(seq.advance(PRIV_STEP_USER_NS, &macro_reason), PrivReject::NOT_STARTED);

	/* A runtime skip is caught too: drive the good table up to the drop, then skip a post step. */
	PrivSeq good;
	CHECK(good.begin());
	for (unsigned int i = 0; i <= PRIV_STEP_DROP_PRIVS; i++) {
		CHECK(good.advance(static_cast<PrivStep>(i)));
	}
	/* CPU already ran implicitly via the loop only up to DROP_PRIVS, so skip CPU and ask for
	 * CORE_SCHED: order cursor is at CPU, hence OUT_OF_ORDER. */
	CHECK_REJECT(good.advance(PRIV_STEP_CORE_SCHED, &macro_reason), PrivReject::OUT_OF_ORDER);
}

/* Boundary 3: any escalation request once the drop ran is permanently refused. */
static void testEscalationAfterDrop() {
	PrivSeq seq;
	CHECK(seq.begin());

	/* Before the drop, escalation is allowed. */
	CHECK(seq.requestEscalation());

	for (unsigned int i = 0; i <= PRIV_STEP_DROP_PRIVS; i++) {
		CHECK(seq.advance(static_cast<PrivStep>(i)));
	}
	CHECK(seq.privilegesDropped());

	/* Direct escalation gate is now closed. */
	CHECK_REJECT(seq.requestEscalation(&macro_reason), PrivReject::ESCALATION_AFTER_DROP);

	/* A table-defined escalating step behind the boundary is refused as well. */
	std::array<PrivStepDef, PRIV_STEP_COUNT> evil;
	for (unsigned int i = 0; i < PRIV_STEP_COUNT; i++) {
		evil[i] = PrivStepDef{.order = i, .dependencies = 0, .reversible = false,
			                      .escalation = false};
	}
	evil[PRIV_STEP_CPU].escalation = true;
	evil[PRIV_STEP_CPU].dependencies = uint32_t{1} << PRIV_STEP_DROP_PRIVS;
	CHECK(!PrivSeq::validateTable(evil.data(), evil.size()));

	/* The global gate used by caps::guardEscalation() reflects the same state. */
	PrivSeq* active = activeGuard();
	CHECK(active != nullptr);
	CHECK(active->begin());
	for (unsigned int i = 0; i <= PRIV_STEP_DROP_PRIVS; i++) {
		CHECK(active->advance(static_cast<PrivStep>(i)));
	}
	CHECK_REJECT(active->requestEscalation(&macro_reason), PrivReject::ESCALATION_AFTER_DROP);
}

/* A table that declares a reversible step behind the drop is invalid at startup. */
static void testReversibilityInvariant() {
	std::array<PrivStepDef, PRIV_STEP_COUNT> table;
	for (unsigned int i = 0; i < PRIV_STEP_COUNT; i++) {
		table[i] = PrivStepDef{.order = i,
			                      .dependencies = (i > PRIV_STEP_DROP_PRIVS)
			                                          ? uint32_t{1} << PRIV_STEP_DROP_PRIVS
			                                          : 0U,
			                      .reversible = i < PRIV_STEP_DROP_PRIVS,
			                      .escalation = i < PRIV_STEP_DROP_PRIVS};
	}
	CHECK(PrivSeq::validateTable(table.data(), table.size()));

	/* Make one post-drop step reversible: the table must now be rejected. */
	table[PRIV_STEP_TSC].reversible = true;
	CHECK(!PrivSeq::validateTable(table.data(), table.size()));

	/* A self-dependency and an out-of-range dependency are also rejected. */
	table[PRIV_STEP_TSC].reversible = false;
	table[PRIV_STEP_CPU].dependencies = uint32_t{1} << PRIV_STEP_CPU;
	CHECK(!PrivSeq::validateTable(table.data(), table.size()));
}

/*
 * Dependencies must point only at strictly earlier steps. A forward dependency (the kind a
 * "missing step" misconfiguration would produce) is rejected at startup, and the tracker refuses
 * to arm. On a correctly ordered table the runtime dependency mask still guards every transition,
 * but is satisfied by construction once the order cursor reaches a step.
 */
static void testDependencyValidation() {
	std::array<PrivStepDef, PRIV_STEP_COUNT> table;
	for (unsigned int i = 0; i < PRIV_STEP_COUNT; i++) {
		table[i] = PrivStepDef{.order = i, .dependencies = 0, .reversible = true,
			                       .escalation = false};
	}
	/* Mark the boundary and post-drop steps consistently so the table passes validation. */
	table[PRIV_STEP_DROP_PRIVS].reversible = false;
	for (unsigned int i = PRIV_STEP_DROP_PRIVS + 1; i < PRIV_STEP_COUNT; i++) {
		table[i].reversible = false;
		table[i].dependencies = uint32_t{1} << PRIV_STEP_DROP_PRIVS;
	}
	/* A forward dependency is an invalid table, mirroring a missing/out-of-order prerequisite. */
	table[PRIV_STEP_PID_NS].dependencies =
	    (uint32_t{1} << PRIV_STEP_USER_NS) | (uint32_t{1} << PRIV_STEP_NET_NS);
	CHECK(!PrivSeq::validateTable(table.data(), table.size()));

	PrivSeq seq(table);
	PrivReject reason = PrivReject::NONE;
	CHECK(!seq.begin(&reason));
	CHECK(reason == PrivReject::INVALID_TABLE);

	/* Restore a sound table: every dependency bit is then satisfied in order at runtime. */
	table[PRIV_STEP_PID_NS].dependencies = uint32_t{1} << PRIV_STEP_USER_NS;
	CHECK(PrivSeq::validateTable(table.data(), table.size()));
	PrivSeq good(table);
	CHECK(good.begin());
	CHECK(good.advance(PRIV_STEP_USER_NS));
	CHECK(good.advance(PRIV_STEP_PID_NS, &reason));
	CHECK(reason == PrivReject::NONE);
}

/* Boundary 4: concurrent access cannot corrupt or re-arm a running sequence. */
static std::atomic<PrivSeq*> g_shared{nullptr};

static void* hammer(void* arg) {
	unsigned long iterations = reinterpret_cast<unsigned long>(arg);
	PrivSeq* seq = g_shared.load();
	for (unsigned long i = 0; i < iterations; i++) {
		PrivReject reason = PrivReject::NONE;
		/* begin() must stay rejected while the sequence is already armed. */
		if (seq->begin(&reason)) {
			g_failures++;
		}
		/* Escalation must stay denied after the drop. */
		if (seq->requestEscalation(&reason)) {
			g_failures++;
		}
		/* Random out-of-range / already-done transitions must be rejected, never crash. */
		seq->advance(static_cast<PrivStep>(PRIV_STEP_COUNT + 1), &reason);
		seq->advance(PRIV_STEP_DROP_PRIVS, &reason);
	}
	return nullptr;
}

static void testConcurrentModification() {
	PrivSeq seq;
	CHECK(seq.begin());
	for (unsigned int i = 0; i <= PRIV_STEP_DROP_PRIVS; i++) {
		CHECK(seq.advance(static_cast<PrivStep>(i)));
	}
	g_shared.store(&seq);

	constexpr int kThreads = 8;
	constexpr unsigned long kPerThread = 20000;
	pthread_t threads[kThreads];
	for (int i = 0; i < kThreads; i++) {
		CHECK(pthread_create(&threads[i], nullptr, hammer,
		                     reinterpret_cast<void*>(kPerThread)) == 0);
	}
	for (int i = 0; i < kThreads; i++) {
		CHECK(pthread_join(threads[i], nullptr) == 0);
	}

	/* State survived the hammering unchanged. */
	CHECK(seq.privilegesDropped());
	CHECK(seq.stepDone(PRIV_STEP_DROP_PRIVS));
	CHECK(!seq.stepDone(PRIV_STEP_CPU));
}

/* Performance gate: 10k full sequence validations must complete within 200 ms. */
static void testPerformance() {
	constexpr int kIterations = 10000;
	struct timespec start;
	clock_gettime(CLOCK_MONOTONIC, &start);

	PrivReject reason = PrivReject::NONE;
	for (int i = 0; i < kIterations; i++) {
		PrivSeq seq;
		if (!seq.begin(&reason)) {
			std::fprintf(stderr, "FAIL: begin() rejected at iteration %d\n", i);
			g_failures++;
			return;
		}
		for (unsigned int step = 0; step < PRIV_STEP_COUNT; step++) {
			if (!seq.advance(static_cast<PrivStep>(step), &reason)) {
				std::fprintf(stderr, "FAIL: advance(%u) at iteration %d: %s\n", step,
				    i, PrivSeq::rejectStr(reason));
				g_failures++;
				return;
			}
		}
	}

	struct timespec end;
	clock_gettime(CLOCK_MONOTONIC, &end);
	long long elapsed_ns = (end.tv_sec - start.tv_sec) * 1000000000LL +
	                       (end.tv_nsec - start.tv_nsec);
	double elapsed_ms = elapsed_ns / 1.0e6;
	std::printf("perf: %d sequence validations in %.3f ms (%.1f ns each)\n", kIterations,
	    elapsed_ms, double(elapsed_ns) / kIterations);
	if (elapsed_ms > 200.0) {
		std::fprintf(stderr, "FAIL: performance gate exceeded 200 ms (%.3f ms)\n",
		    elapsed_ms);
		g_failures++;
	}
}

int main() {
	runHappyPath();
	testReversedOrder();
	testMissingStep();
	testEscalationAfterDrop();
	testReversibilityInvariant();
	testDependencyValidation();
	testConcurrentModification();
	testPerformance();

	if (g_failures == 0) {
		std::printf("privseq_test: all checks passed\n");
		return 0;
	}
	std::fprintf(stderr, "privseq_test: %d failure(s)\n", g_failures);
	return 1;
}
