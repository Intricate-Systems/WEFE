#include "test_framework.hpp"

#include <algorithm>

namespace testing {

namespace {

int g_Failures = 0;
std::string g_CurrentTest;

} // namespace

std::vector<TestCase>& Registry() {
    static std::vector<TestCase> registry;
    return registry;
}

Registrar::Registrar(std::string name, std::function<void()> body) {
    Registry().push_back(TestCase{std::move(name), std::move(body)});
}

void ReportFailure(const char* file, int line, const std::string& message) {
    ++g_Failures;
    std::cerr << "  FAIL " << g_CurrentTest << " (" << file << ":" << line << "): " << message
              << '\n';
}

int RunAll(const std::string& filter) {
    std::vector<TestCase> tests = Registry();
    std::sort(tests.begin(), tests.end(),
              [](const TestCase& left, const TestCase& right) { return left.Name < right.Name; });

    int executed = 0;
    int failedTests = 0;
    for (const TestCase& test : tests) {
        if (!filter.empty() && test.Name.find(filter) == std::string::npos) {
            continue;
        }
        g_CurrentTest = test.Name;
        const int before = g_Failures;
        try {
            test.Body();
        } catch (const std::exception& error) {
            ReportFailure(__FILE__, __LINE__, std::string("uncaught exception: ") + error.what());
        } catch (...) {
            ReportFailure(__FILE__, __LINE__, "uncaught non-standard exception");
        }
        ++executed;
        if (g_Failures != before) {
            ++failedTests;
            std::cerr << "[failed]  " << test.Name << '\n';
        } else {
            std::cout << "[passed]  " << test.Name << '\n';
        }
    }

    std::cout << "\n" << executed << " test(s) run, " << failedTests << " failed, " << g_Failures
              << " assertion failure(s)\n";
    if (executed == 0) {
        std::cerr << "no tests matched filter '" << filter << "'\n";
        return 2;
    }
    return failedTests == 0 ? 0 : 1;
}

} // namespace testing

int main(int argc, char** argv) {
    const std::string filter = argc > 1 ? argv[1] : "";
    return testing::RunAll(filter);
}
