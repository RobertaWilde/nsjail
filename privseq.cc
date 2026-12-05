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

#include "privseq.h"

#include <string.h>

namespace {

constexpr uint32_t kBit(PrivStep step) {
	return uint32_t{1} << static_cast<unsigned int>(step);
}

/*
 * The canonical privilege-transition table.
 *
 * Steps before PRIV_STEP_DROP_PRIVS run with elevated credentials and are the only ones allowed to
 * escalate. PRIV_STEP_DROP_PRIVS is the irreversible boundary (PR_SET_NO_NEW_PRIVS + capability
 * drop); everything after it is unprivileged and irreversible too.
 */
constexpr std::array<PrivStepDef, PRIV_STEP_COUNT> kDefaultTable = {{
    /* order, dependencies, reversible, escalation */
    {0, 0, true, true},   /* PRIV_STEP_USER_NS */
    {1, kBit(PRIV_STEP_USER_NS), true, true},   /* PRIV_STEP_PID_NS */
    {2, kBit(PRIV_STEP_PID_NS), true, true},    /* PRIV_STEP_MOUNT_NS */
    {3, kBit(PRIV_STEP_USER_NS), true, true},   /* PRIV_STEP_NET_NS */
    {4, kBit(PRIV_STEP_USER_NS), true, true},   /* PRIV_STEP_UTS_NS */
    {5, kBit(PRIV_STEP_USER_NS), true, true},   /* PRIV_STEP_CGROUP_NS */
    {6,
	kBit(PRIV_STEP_USER_NS) | kBit(PRIV_STEP_PID_NS) | kBit(PRIV_STEP_MOUNT_NS) |
	    kBit(PRIV_STEP_NET_NS) | kBit(PRIV_STEP_UTS_NS) | kBit(PRIV_STEP_CGROUP_NS),
	false, false},  /* PRIV_STEP_DROP_PRIVS */
    {7, kBit(PRIV_STEP_DROP_PRIVS), false, false},  /* PRIV_STEP_CPU */
    {8, kBit(PRIV_STEP_DROP_PRIVS), false, false},  /* PRIV_STEP_CORE_SCHED */
    {9, kBit(PRIV_STEP_DROP_PRIVS), false, false},  /* PRIV_STEP_TSC */
    {10, kBit(PRIV_STEP_DROP_PRIVS), false, false}, /* PRIV_STEP_RLIMITS */
    {11, kBit(PRIV_STEP_DROP_PRIVS), false, false}, /* PRIV_STEP_PREPARE_ENV */
    {12, kBit(PRIV_STEP_DROP_PRIVS), false, false}, /* PRIV_STEP_FDS */
}};

}  // namespace

PrivSeq::PrivSeq() : table_(kDefaultTable) {
	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_NORMAL);
	pthread_mutex_init(&mutex_, &attr);
	pthread_mutexattr_destroy(&attr);
	done_ = 0;
	cursor_ = 0;
	started_ = false;
	dropped_ = false;
	last_reject_ = PrivReject::NONE;
}

PrivSeq::PrivSeq(const std::array<PrivStepDef, PRIV_STEP_COUNT>& table) : table_(table) {
	pthread_mutex_init(&mutex_, nullptr);
	done_ = 0;
	cursor_ = 0;
	started_ = false;
	dropped_ = false;
	last_reject_ = PrivReject::NONE;
}

PrivSeq::~PrivSeq() {
	pthread_mutex_destroy(&mutex_);
}

bool PrivSeq::validId(PrivStep step) const {
	return static_cast<unsigned int>(step) < static_cast<unsigned int>(PRIV_STEP_COUNT);
}

bool PrivSeq::validateTable(const PrivStepDef* table, size_t count, PrivReject* reason) {
	if (table == nullptr || count != static_cast<size_t>(PRIV_STEP_COUNT)) {
		if (reason != nullptr) {
			*reason = PrivReject::INVALID_TABLE;
		}
		return false;
	}

	bool order_seen[PRIV_STEP_COUNT] = {};
	for (size_t i = 0; i < count; i++) {
		const PrivStepDef& def = table[i];

		/* The order column must be a strict 0..count-1 permutation with no duplicates. */
		if (def.order >= count || order_seen[def.order]) {
			if (reason != nullptr) {
				*reason = PrivReject::INVALID_TABLE;
			}
			return false;
		}
		order_seen[def.order] = true;

		/* Dependencies may only reference existing steps and must not be self-referential. */
		const uint32_t valid_mask = (uint32_t{1} << count) - 1U;
		if ((def.dependencies & ~valid_mask) != 0 ||
		    (def.dependencies & kBit(static_cast<PrivStep>(i))) != 0) {
			if (reason != nullptr) {
				*reason = PrivReject::INVALID_TABLE;
			}
			return false;
		}

		/* A dependency must strictly precede the step that requires it. */
		for (unsigned int dep = 0; dep < count; dep++) {
			if ((def.dependencies & kBit(static_cast<PrivStep>(dep))) &&
			    table[dep].order >= def.order) {
				if (reason != nullptr) {
					*reason = PrivReject::INVALID_TABLE;
				}
				return false;
			}
		}
	}

	const PrivStepDef& drop = table[PRIV_STEP_DROP_PRIVS];

	/* The drop is the irreversibility boundary: it cannot escalate and cannot be reversible. */
	if (drop.reversible || drop.escalation) {
		if (reason != nullptr) {
			*reason = PrivReject::INVALID_TABLE;
		}
		return false;
	}

	for (size_t i = 0; i < count; i++) {
		const PrivStepDef& def = table[i];
		const bool after_drop = def.order > drop.order;

		/* Escalation is only legal before the drop; the drop itself is handled above. */
		if (def.escalation && after_drop) {
			if (reason != nullptr) {
				*reason = PrivReject::INVALID_TABLE;
			}
			return false;
		}

		/* Nothing behind the no-new-privs boundary may be reversible. */
		if (after_drop && def.reversible) {
			if (reason != nullptr) {
				*reason = PrivReject::INVALID_TABLE;
			}
			return false;
		}

		/* Every post-drop step must explicitly depend on the drop. */
		if (after_drop && (def.dependencies & kBit(PRIV_STEP_DROP_PRIVS)) == 0) {
			if (reason != nullptr) {
				*reason = PrivReject::INVALID_TABLE;
			}
			return false;
		}
	}

	if (reason != nullptr) {
		*reason = PrivReject::NONE;
	}
	return true;
}

bool PrivSeq::begin(PrivReject* reason) {
	pthread_mutex_lock(&mutex_);
	PrivReject why = PrivReject::NONE;
	if (started_) {
		why = PrivReject::ALREADY_STARTED;
	} else if (!validateTable(table_.data(), table_.size(), &why)) {
		/* why is already set to INVALID_TABLE */
	} else {
		started_ = true;
		done_ = 0;
		cursor_ = 0;
		dropped_ = false;
	}
	last_reject_ = why;
	pthread_mutex_unlock(&mutex_);
	if (reason != nullptr) {
		*reason = why;
	}
	return why == PrivReject::NONE;
}

bool PrivSeq::advance(PrivStep step, PrivReject* reason) {
	pthread_mutex_lock(&mutex_);
	PrivReject why = PrivReject::NONE;

	if (!started_) {
		why = PrivReject::NOT_STARTED;
	} else if (!validId(step)) {
		why = PrivReject::OUT_OF_RANGE;
	} else if ((done_ & kBit(step)) != 0) {
		why = PrivReject::ALREADY_DONE;
	} else {
		const PrivStepDef& def = table_[static_cast<size_t>(step)];

		/* Ordering: the next step must be the earliest not-yet-completed one. */
		if (def.order != cursor_) {
			why = PrivReject::OUT_OF_ORDER;
		} else if ((def.dependencies & ~done_) != 0) {
			why = PrivReject::MISSING_DEPENDENCY;
		/*
		 * Defense in depth: validateTable() already forbids escalating steps behind the drop,
		 * so a well-formed table cannot reach this. It still rejects a corrupted in-memory table.
		 */
		} else if (def.escalation && dropped_) {
			why = PrivReject::ESCALATION_AFTER_DROP;
		} else {
			done_ |= kBit(step);
			cursor_++;
			if (step == PRIV_STEP_DROP_PRIVS) {
				dropped_ = true;
			}
		}
	}

	last_reject_ = why;
	pthread_mutex_unlock(&mutex_);
	if (reason != nullptr) {
		*reason = why;
	}
	return why == PrivReject::NONE;
}

bool PrivSeq::requestEscalation(PrivReject* reason) {
	pthread_mutex_lock(&mutex_);
	PrivReject why = PrivReject::NONE;
	if (!started_) {
		why = PrivReject::NOT_STARTED;
	} else if (dropped_) {
		why = PrivReject::ESCALATION_AFTER_DROP;
	}
	last_reject_ = why;
	pthread_mutex_unlock(&mutex_);
	if (reason != nullptr) {
		*reason = why;
	}
	return why == PrivReject::NONE;
}

bool PrivSeq::started() const {
	pthread_mutex_lock(&mutex_);
	bool value = started_;
	pthread_mutex_unlock(&mutex_);
	return value;
}

bool PrivSeq::stepDone(PrivStep step) const {
	pthread_mutex_lock(&mutex_);
	bool value = validId(step) && (done_ & kBit(step)) != 0;
	pthread_mutex_unlock(&mutex_);
	return value;
}

bool PrivSeq::privilegesDropped() const {
	pthread_mutex_lock(&mutex_);
	bool value = dropped_;
	pthread_mutex_unlock(&mutex_);
	return value;
}

PrivReject PrivSeq::lastReject() const {
	pthread_mutex_lock(&mutex_);
	PrivReject value = last_reject_;
	pthread_mutex_unlock(&mutex_);
	return value;
}

const char* PrivSeq::stepName(PrivStep step) {
	static const char* const names[PRIV_STEP_COUNT] = {
	    "user_ns",	"pid_ns",	     "mount_ns",	 "net_ns",
	    "uts_ns",	"cgroup_ns",	     "drop_privs",	 "cpu",
	    "core_sched", "tsc",	     "rlimits",		 "prepare_env",
	    "fds",
	};
	if (static_cast<unsigned int>(step) >= static_cast<unsigned int>(PRIV_STEP_COUNT)) {
		return "unknown";
	}
	return names[static_cast<size_t>(step)];
}

const char* PrivSeq::rejectStr(PrivReject reason) {
	switch (reason) {
	case PrivReject::NONE:
		return "none";
	case PrivReject::NOT_STARTED:
		return "sequence not started";
	case PrivReject::ALREADY_STARTED:
		return "sequence already started";
	case PrivReject::OUT_OF_RANGE:
		return "step id out of range";
	case PrivReject::ALREADY_DONE:
		return "step already completed";
	case PrivReject::OUT_OF_ORDER:
		return "step requested out of order";
	case PrivReject::MISSING_DEPENDENCY:
		return "step dependency missing";
	case PrivReject::ESCALATION_AFTER_DROP:
		return "privilege escalation requested after drop";
	case PrivReject::INVALID_TABLE:
		return "invalid privilege step table";
	}
	return "unrecognized rejection";
}

/*
 * One guard per containment run. thread_local so a clone()'d child and the monitor threads never
 * share sequence state. It is constructed lazily on first access and reset by begin() at startup.
 */
static thread_local PrivSeq g_thread_guard;

PrivSeq* activeGuard() {
	return &g_thread_guard;
}
