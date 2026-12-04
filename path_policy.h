#ifndef NS_PATH_POLICY_H
#define NS_PATH_POLICY_H

#include <stdint.h>

#include <atomic>
#include <initializer_list>
#include <string>
#include <vector>

namespace util {

struct PathValidation {
	bool allowed = false;
	/* Absolute path after lexical normalisation and symlink resolution. */
	std::string canonical_path;
	/* Human-readable denial cause, empty when allowed. */
	std::string reason;
};

/*
 * Resolve a filesystem path to an absolute canonical path.
 *
 * Existing symlinks are followed. Missing trailing components are retained
 * after resolving their deepest existing parent, which is needed for mount
 * destinations that nsjail creates itself. A symlink that cannot be resolved
 * (including a dangling symlink) is rejected instead of silently treated as a
 * plain missing file.
 */
bool canonicalizePath(
    const std::string& path, std::string* canonical, std::string* reason = nullptr);

/* Canonicalise the path currently referenced by an open descriptor. */
bool canonicalizeFdPath(int fd, std::string* canonical, std::string* reason = nullptr);

/*
 * Component-aware containment test. A canonical path is contained when it is
 * the base itself or starts with base + '/'. Case is compared exactly, and
 * "/srv/data-other" is not considered a child of "/srv/data".
 */
bool isPathWithin(const std::string& canonical_base, const std::string& canonical_path);

/*
 * An immutable-at-use allowlist of canonical absolute paths.
 *
 * addAllowedPath() resolves and canonicalises every configured root once. Each
 * validate() call canonicalises the target again, then performs component-wise
 * containment checks. All rejected attempts are logged and counted.
 */
class PathPolicy {
    public:
	PathPolicy() = default;
	explicit PathPolicy(const std::vector<std::string>& allowed_paths);
	PathPolicy(std::initializer_list<std::string> allowed_paths);

	bool addAllowedPath(const std::string& allowed_path);

	bool validate(const std::string& path, PathValidation* result = nullptr) const;
	bool validateCanonical(
	    const std::string& canonical_path, PathValidation* result = nullptr) const;

	bool contains(const std::string& canonical_path) const;
	bool valid() const {
		return !allowed_paths_.empty();
	}
	const std::vector<std::string>& allowedPaths() const {
		return allowed_paths_;
	}
	uint64_t rejectedCount() const {
		return rejected_count_.load(std::memory_order_relaxed);
	}

    private:
	bool reject(PathValidation* result, const std::string& path, const std::string& canonical,
	    const std::string& reason, const char* category) const;

	std::vector<std::string> allowed_paths_;
	mutable std::atomic<uint64_t> rejected_count_{0};
};

}  // namespace util

#endif /* NS_PATH_POLICY_H */
