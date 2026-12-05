/*

   nsjail - privilege-drop sequence ordering and irreversibility guard
   -----------------------------------------

   Copyright 2014 Google Inc. All Rights Reserved.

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

#ifndef NS_PRIVSEQ_H
#define NS_PRIVSEQ_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <array>

/*
 * Privilege-transition steps, in the exact order in which containProc() must run them.
 *
 * Every transition that needs elevated credentials (namespace creation, mounts) is placed before
 * PRIV_STEP_DROP_PRIVS. Once PRIV_STEP_DROP_PRIVS ran (prctl(PR_SET_NO_NEW_PRIVS) plus the
 * capability drop), only irreversible, unprivileged steps remain. In particular, resources that
 * require write access while still privileged - e.g. the daemon log file - must be opened before
 * this point, because re-acquiring privileges afterwards is explicitly refused.
 */
enum PrivStep : unsigned int {
	PRIV_STEP_USER_NS = 0,
	PRIV_STEP_PID_NS,
	PRIV_STEP_MOUNT_NS,
	PRIV_STEP_NET_NS,
	PRIV_STEP_UTS_NS,
	PRIV_STEP_CGROUP_NS,
	PRIV_STEP_DROP_PRIVS,
	PRIV_STEP_CPU,
	PRIV_STEP_CORE_SCHED,
	PRIV_STEP_TSC,
	PRIV_STEP_RLIMITS,
	PRIV_STEP_PREPARE_ENV,
	PRIV_STEP_FDS,

	PRIV_STEP_COUNT,
};

/* Why a requested transition was rejected. */
enum class PrivReject {
	NONE = 0,
	NOT_STARTED,
	ALREADY_STARTED,
	OUT_OF_RANGE,
	ALREADY_DONE,
	/* A step was requested while a strictly earlier step in the canonical sequence is pending. */
	OUT_OF_ORDER,
	/* An explicit dependency of the requested step has not run yet. */
	MISSING_DEPENDENCY,
	/* A privilege-escalating step was requested after the privilege drop. */
	ESCALATION_AFTER_DROP,
	/* The static step table itself is malformed (checked once at startup). */
	INVALID_TABLE,
};

/*
 * Static description of one transition.
 *
 * - order:        canonical position in the sequence (a strict 0..PRIV_STEP_COUNT-1 permutation).
 * - dependencies: bitmask of step ids that must have completed before this step may run.
 * - reversible:   whether the transition can be undone. The privilege drop and every step behind
 *                 the no-new-privs boundary are irreversible.
 * - escalation:   true when the step (re)acquires or relies on elevated credentials. Such steps are
 *                 forbidden after PRIV_STEP_DROP_PRIVS.
 */
struct PrivStepDef {
	unsigned int order;
	uint32_t dependencies;
	bool reversible;
	bool escalation;
};

/*
 * Runtime guard for one containProc() run.

 * The step table is const after construction: there is intentionally no mutator, so a sequence
 * definition cannot be changed concurrently. begin() freezes the per-run tracker, and every
 * subsequent transition goes through advance()/requestEscalation(), which take an internal mutex,
 * making concurrent attempts to tamper with the running sequence observable as rejections.
 */
class PrivSeq {
public:
	PrivSeq();
	explicit PrivSeq(const std::array<PrivStepDef, PRIV_STEP_COUNT>& table);
	~PrivSeq();

	PrivSeq(const PrivSeq&) = delete;
	PrivSeq& operator=(const PrivSeq&) = delete;

	/* Validates the table once and arms the tracker. Rejected if the table is invalid or the
	 * tracker was already armed. */
	bool begin(PrivReject* reason = nullptr);
	/* Records that 'step' is about to run, enforcing order, dependencies and the drop boundary. */
	bool advance(PrivStep step, PrivReject* reason = nullptr);
	/* Gate for any privilege-acquiring operation; refused once the drop ran. */
	bool requestEscalation(PrivReject* reason = nullptr);

	bool started() const;
	bool stepDone(PrivStep step) const;
	bool privilegesDropped() const;
	PrivReject lastReject() const;

	/* Static table validation, exposed so the startup self-check can call it directly. */
	static bool validateTable(const PrivStepDef* table, size_t count, PrivReject* reason = nullptr);
	static const char* stepName(PrivStep step);
	static const char* rejectStr(PrivReject reason);

private:
	static uint32_t bit(PrivStep step) {
		return uint32_t{1} << static_cast<unsigned int>(step);
	}
	bool validId(PrivStep step) const;

	std::array<PrivStepDef, PRIV_STEP_COUNT> table_;
	mutable pthread_mutex_t mutex_;
	uint32_t done_;
	unsigned int cursor_;
	bool started_;
	bool dropped_;
	PrivReject last_reject_;
};

/*
 * Accessor for the per-thread guard used by containProc(). Always non-null; the tracker is merely
 * disarmed until begin() runs. Lower-level privilege code (caps) routes escalation requests
 * through this same irreversibility gate.
 */
PrivSeq* activeGuard();

#endif /* NS_PRIVSEQ_H */
