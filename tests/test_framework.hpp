#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <type_traits>
#include <vector>

namespace testing {

struct TestCase {
    std::string Name;
    std::function<void()> Body;
};

std::vector<TestCase>& Registry();

struct Registrar {
    Registrar(std::string name, std::function<void()> body);
};

void ReportFailure(const char* file, int line, const std::string& message);

int RunAll(const std::string& filter);

template <typename T>
std::string Describe(const T& value) {
    if constexpr (std::is_enum_v<T>) {
        return std::to_string(static_cast<long long>(static_cast<std::underlying_type_t<T>>(value)));
    } else if constexpr (std::is_arithmetic_v<T>) {
        std::ostringstream stream;
        stream << value;
        return stream.str();
    } else {
        std::ostringstream stream;
        stream << value;
        return stream.str();
    }
}

inline std::string Describe(bool value) { return value ? "true" : "false"; }

inline std::string Describe(const std::vector<unsigned char>& value) {
    std::ostringstream stream;
    stream << "bytes[" << value.size() << "]";
    return stream.str();
}

} // namespace testing

#define WEFE_CONCAT_INNER(a, b) a##b
#define WEFE_CONCAT(a, b) WEFE_CONCAT_INNER(a, b)

#define TEST(suite_name)                                                              \
    static void suite_name();                                                         \
    static ::testing::Registrar WEFE_CONCAT(registrar_, suite_name)(#suite_name,      \
                                                                   suite_name);       \
    static void suite_name()

#define EXPECT_TRUE(condition)                                                        \
    do {                                                                              \
        if (!(condition)) {                                                           \
            ::testing::ReportFailure(__FILE__, __LINE__, "expected: " #condition);    \
        }                                                                             \
    } while (false)

#define EXPECT_FALSE(condition) EXPECT_TRUE(!(condition))

#define EXPECT_EQ(actual, expected)                                                   \
    do {                                                                              \
        const auto& wefe_actual = (actual);                                           \
        const auto& wefe_expected = (expected);                                       \
        if (!(wefe_actual == wefe_expected)) {                                        \
            ::testing::ReportFailure(__FILE__, __LINE__,                              \
                                     std::string("expected " #actual " == " #expected) + \
                                         " but got '" + ::testing::Describe(wefe_actual) + \
                                         "' vs '" + ::testing::Describe(wefe_expected) + "'"); \
        }                                                                             \
    } while (false)

#define EXPECT_NE(actual, expected)                                                   \
    do {                                                                              \
        if ((actual) == (expected)) {                                                 \
            ::testing::ReportFailure(__FILE__, __LINE__,                              \
                                     "expected " #actual " != " #expected);          \
        }                                                                             \
    } while (false)

#define ASSERT_TRUE(condition)                                                        \
    do {                                                                              \
        if (!(condition)) {                                                           \
            ::testing::ReportFailure(__FILE__, __LINE__, "assert: " #condition);      \
            return;                                                                   \
        }                                                                             \
    } while (false)

#define ASSERT_EQ(actual, expected)                                                   \
    do {                                                                              \
        if (!((actual) == (expected))) {                                              \
            ::testing::ReportFailure(__FILE__, __LINE__,                              \
                                     std::string("assert " #actual " == " #expected) + \
                                         " but got '" + ::testing::Describe(actual) +  \
                                         "' vs '" + ::testing::Describe(expected) + "'"); \
            return;                                                                   \
        }                                                                             \
    } while (false)

#define EXPECT_THROWS_CODE(expression, expected_code)                                 \
    do {                                                                              \
        bool wefe_thrown = false;                                                     \
        try {                                                                         \
            static_cast<void>(expression);                                            \
        } catch (const ::wefe::Error& wefe_error) {                                   \
            wefe_thrown = true;                                                       \
            if (wefe_error.Code() != (expected_code)) {                               \
                ::testing::ReportFailure(__FILE__, __LINE__,                          \
                                         std::string("expected error code ") +        \
                                             ::wefe::ToString(expected_code).data() +  \
                                             " but got " +                            \
                                             ::wefe::ToString(wefe_error.Code()).data() + \
                                             ": " + wefe_error.what());               \
            }                                                                         \
        }                                                                             \
        if (!wefe_thrown) {                                                           \
            ::testing::ReportFailure(__FILE__, __LINE__,                              \
                                     "expected an exception from " #expression);      \
        }                                                                             \
    } while (false)
