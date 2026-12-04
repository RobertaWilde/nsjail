#include "path_policy.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <string>
#include <vector>

#include "logs.h"

namespace util {

namespace {

std::string joinPath(const std::string& base, const std::string& component) {
	if (component.empty()) {
		return base;
	}
	if (base == "/") {
		return "/" + component;
	}
	return base + "/" + component;
}

std::string popComponent(const std::string& path) {
	const size_t slash = path.rfind('/');
	if (slash == std::string::npos || slash == 0) {
		return "/";
	}
	return path.substr(0, slash);
}

bool setReason(std::string* reason, const std::string& value) {
	if (reason) {
		*reason = value;
	}
	return false;
}

bool canonicalizeImpl(const std::string& path, std::string* canonical, std::string* reason) {
	if (canonical == nullptr) {
		return setReason(reason, "null output path");
	}
	canonical->clear();
	if (path.empty()) {
		return setReason(reason, "empty path");
	}
	if (path.find('\0') != std::string::npos) {
		return setReason(reason, "embedded NUL");
	}

	char* resolved = realpath(path.c_str(), nullptr);
	if (resolved != nullptr) {
		*canonical = resolved;
		free(resolved);
		return true;
	}

	const int resolve_errno = errno;
	if (resolve_errno != ENOENT) {
		return setReason(reason, strerror(resolve_errno));
	}

	/*
	 * realpath() stops at the first missing component. Walk existing components
	 * through realpath() so symlinks and '..' retain kernel lookup semantics,
	 * then append the missing tail lexically.
	 */
	std::string current;
	if (path[0] == '/') {
		current = "/";
	} else {
		char* cwd = realpath(".", nullptr);
		if (cwd == nullptr) {
			return setReason(reason, "cannot resolve current directory");
		}
		current = cwd;
		free(cwd);
	}

	std::vector<std::string> components;
	components.reserve(path.size() / 2 + 1);
	size_t start = 0;
	while (start <= path.size()) {
		const size_t slash = path.find('/', start);
		const size_t end = slash == std::string::npos ? path.size() : slash;
		components.push_back(path.substr(start, end - start));
		if (slash == std::string::npos) {
			break;
		}
		start = slash + 1;
	}

	bool missing_tail = false;
	for (const auto& component : components) {
		if (component.empty() || component == ".") {
			continue;
		}
		if (component == "..") {
			current = popComponent(current);
			continue;
		}

		if (missing_tail) {
			current = joinPath(current, component);
			continue;
		}

		const std::string candidate = joinPath(current, component);
		resolved = realpath(candidate.c_str(), nullptr);
		if (resolved != nullptr) {
			current = resolved;
			free(resolved);
			continue;
		}

		const int component_errno = errno;
		if (component_errno != ENOENT) {
			return setReason(reason, strerror(component_errno));
		}

		struct stat st = {};
		if (lstat(candidate.c_str(), &st) == 0) {
			/*
			 * A dangling symlink (or any existing object that realpath()
			 * could not traverse) must fail closed. Treating it as a missing
			 * leaf would let a later lookup follow it outside the allowlist.
			 */
			return setReason(reason,
			    S_ISLNK(st.st_mode) ? "unresolved symbolic link"
						: "path component cannot be resolved");
		}
		if (errno != ENOENT) {
			return setReason(reason, strerror(errno));
		}
		current = candidate;
		missing_tail = true;
	}

	*canonical = current;
	return true;
}

}  // namespace

bool canonicalizePath(
    const std::string& path, std::string* canonical, std::string* reason) {
	return canonicalizeImpl(path, canonical, reason);
}

bool canonicalizeFdPath(int fd, std::string* canonical, std::string* reason) {
	if (fd < 0) {
		return setReason(reason, "invalid file descriptor");
	}
	return canonicalizeImpl("/proc/self/fd/" + std::to_string(fd), canonical, reason);
}

bool isPathWithin(const std::string& canonical_base, const std::string& canonical_path) {
	if (canonical_base.empty() || canonical_base[0] != '/' || canonical_path.empty() ||
	    canonical_path[0] != '/') {
		return false;
	}
	if (canonical_base == "/") {
		return true;
	}
	if (canonical_path.size() < canonical_base.size() ||
	    canonical_path.compare(0, canonical_base.size(), canonical_base) != 0) {
		return false;
	}
	return canonical_path.size() == canonical_base.size() ||
	       canonical_path[canonical_base.size()] == '/';
}

PathPolicy::PathPolicy(const std::vector<std::string>& allowed_paths) {
	for (const auto& allowed_path : allowed_paths) {
		addAllowedPath(allowed_path);
	}
}

PathPolicy::PathPolicy(std::initializer_list<std::string> allowed_paths) {
	for (const auto& allowed_path : allowed_paths) {
		addAllowedPath(allowed_path);
	}
}

bool PathPolicy::addAllowedPath(const std::string& allowed_path) {
	std::string canonical;
	std::string reason;
	if (!canonicalizePath(allowed_path, &canonical, &reason)) {
		LOG_E("Rejected invalid sandbox allowlist path %s: %s", allowed_path.c_str(),
		    reason.c_str());
		return false;
	}
	struct stat st = {};
	if (lstat(canonical.c_str(), &st) == -1) {
		PLOG_E("Rejected missing sandbox allowlist path %s", canonical.c_str());
		return false;
	}

	for (const auto& existing : allowed_paths_) {
		if (existing == canonical) {
			return true;
		}
	}
	allowed_paths_.push_back(canonical);
	LOG_D("Sandbox allowlist root resolved: %s -> %s", allowed_path.c_str(),
	    canonical.c_str());
	return true;
}

bool PathPolicy::reject(PathValidation* result, const std::string& path,
    const std::string& canonical, const std::string& reason, const char* category) const {
	rejected_count_.fetch_add(1, std::memory_order_relaxed);
	if (reason.empty()) {
		LOG_E("Rejected sandbox path (%s): %s%s%s", category, path.c_str(),
		    canonical.empty() ? "" : " -> ", canonical.c_str());
	} else {
		LOG_E("Rejected sandbox path (%s): %s%s%s (%s)", category, path.c_str(),
		    canonical.empty() ? "" : " -> ", canonical.c_str(), reason.c_str());
	}
	if (result) {
		result->allowed = false;
		result->canonical_path = canonical;
		result->reason = reason.empty() ? category : reason;
	}
	return false;
}

bool PathPolicy::validate(
    const std::string& path, PathValidation* result) const {
	if (result) {
		*result = PathValidation{};
	}
	if (allowed_paths_.empty()) {
		return reject(result, path, "", "no allowed sandbox paths", "outside allowlist");
	}

	std::string canonical;
	std::string reason;
	if (!canonicalizePath(path, &canonical, &reason)) {
		return reject(result, path, canonical, reason, "invalid path");
	}
	return validateCanonical(canonical, result);
}

bool PathPolicy::validateCanonical(
    const std::string& canonical_path, PathValidation* result) const {
	if (result) {
		*result = PathValidation{};
	}
	if (allowed_paths_.empty()) {
		return reject(result, canonical_path, canonical_path, "no allowed sandbox paths",
		    "outside allowlist");
	}
	for (const auto& allowed_path : allowed_paths_) {
		if (isPathWithin(allowed_path, canonical_path)) {
			if (result) {
				result->allowed = true;
				result->canonical_path = canonical_path;
			}
			return true;
		}
	}
	return reject(result, canonical_path, canonical_path, "path is outside allowed roots",
	    "outside allowlist");
}

bool PathPolicy::contains(const std::string& canonical_path) const {
	for (const auto& allowed_path : allowed_paths_) {
		if (isPathWithin(allowed_path, canonical_path)) {
			return true;
		}
	}
	return false;
}

}  // namespace util
