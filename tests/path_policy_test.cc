#include <assert.h>
#include <cstring>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <iostream>
#include <string>

#include "logs.h"
#include "path_policy.h"

namespace logs {

enum llevel_t getLogLevel(void) {
	return ERROR;
}

void logMsg(enum llevel_t, const char*, int, bool, const char*, ...) {}

}  // namespace logs

static void makeDir(const std::string& path) {
	if (mkdir(path.c_str(), 0755) == -1) {
		std::cerr << "mkdir(" << path << "): " << strerror(errno) << "\n";
		exit(1);
	}
}

static void makeFile(const std::string& path) {
	FILE* f = fopen(path.c_str(), "w");
	if (!f) {
		std::cerr << "fopen(" << path << "): " << strerror(errno) << "\n";
		exit(1);
	}
	fputs("x\n", f);
	fclose(f);
}

static void makeSymlink(const std::string& target, const std::string& link) {
	if (symlink(target.c_str(), link.c_str()) == -1) {
		std::cerr << "symlink(" << target << ", " << link << "): " << strerror(errno) << "\n";
		exit(1);
	}
}

static bool allowed(
    const util::PathPolicy& policy, const std::string& path, std::string* canonical = nullptr) {
	util::PathValidation result;
	const bool ret = policy.validate(path, &result);
	if (canonical) {
		*canonical = result.canonical_path;
	}
	return ret;
}

int main() {
	char base_template[] = "/tmp/nsjail-path-policy.XXXXXX";
	char* base_raw = mkdtemp(base_template);
	assert(base_raw != nullptr);
	const std::string base = base_raw;
	const std::string root = base + "/Allowed";
	const std::string lower_case = base + "/allowed";
	const std::string sibling = base + "/Allowed-other";
	const std::string outside = base + "/outside";

	makeDir(root);
	makeDir(lower_case);
	makeDir(sibling);
	makeDir(outside);
	makeDir(root + "/sub");
	makeDir(root + "/Case");
	makeDir(root + "/case");
	makeFile(root + "/file");
	makeFile(root + "/sub/file");
	makeFile(outside + "/file");
	makeFile(lower_case + "/file");
	makeFile(sibling + "/file");
	makeSymlink(outside, root + "/escape");
	makeSymlink(root + "/sub", root + "/inside");
	makeSymlink(outside + "/missing", root + "/dangling");

	util::PathPolicy policy({root});
	assert(policy.valid());
	assert(policy.allowedPaths().size() == 1);
	assert(policy.allowedPaths()[0] == root);

	assert(allowed(policy, root));
	assert(allowed(policy, root + "/file"));
	assert(allowed(policy, root + "/sub/file"));
	assert(allowed(policy, root + "/new/child"));
	assert(allowed(policy, root + "/missing/../file"));

	std::string canonical;
	assert(allowed(policy, root + "/inside/file", &canonical));
	assert(canonical == root + "/sub/file");

	assert(!allowed(policy, root + "/../outside/file"));
	/* '..' is resolved before comparison, so an in-tree round trip is allowed. */
	assert(allowed(policy, root + "/../Allowed/file"));
	assert(!allowed(policy, sibling + "/file"));
	assert(!allowed(policy, lower_case + "/file"));
	assert(!allowed(policy, root + "/escape/file"));
	assert(!allowed(policy, root + "/escape"));
	assert(!allowed(policy, root + "/dangling"));
	std::string with_nul = root;
	with_nul.push_back('\0');
	with_nul += "/file";
	assert(!allowed(policy, with_nul));
	assert(!allowed(policy, ""));

	/* The canonical form is used for the comparison, not a lexical prefix. */
	util::PathValidation result;
	assert(policy.validateCanonical(root + "/sub/file", &result));
	assert(result.allowed);
	assert(!policy.validateCanonical(sibling + "/file", &result));
	assert(!result.allowed);

	const uint64_t rejections = policy.rejectedCount();
	assert(rejections >= 9);

	/* An allowed root must itself resolve. */
	util::PathPolicy invalid;
	assert(!invalid.addAllowedPath(base + "/does-not-exist"));
	assert(!invalid.valid());

	/* Ten thousand resolutions must stay below the 100 ms budget. */
	std::string warm;
	assert(util::canonicalizePath(root + "/sub/file", &warm));
	const auto started = std::chrono::steady_clock::now();
	for (int i = 0; i < 10000; i++) {
		assert(policy.validate(root + "/sub/file"));
	}
	const auto elapsed = std::chrono::duration<double, std::milli>(
	    std::chrono::steady_clock::now() - started)
				 .count();
	std::cout << "path policy 10000 checks: " << elapsed << " ms\n";
	assert(elapsed < 100.0);

	std::filesystem::remove_all(base);
	std::cout << "OK path_policy_test passed\n";
	return 0;
}
