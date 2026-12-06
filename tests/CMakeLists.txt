set(WEFE_TEST_SOURCES
    test_main.cpp
    test_headers.cpp
    test_sections.cpp
    test_imports_exports.cpp
    test_directories.cpp
    test_roundtrip.cpp
    test_modification.cpp
    test_validation.cpp
    test_capi.cpp
    test_extended.cpp
    test_pinvoke.cpp
    test_fuzz.cpp)

add_executable(wefe_tests ${WEFE_TEST_SOURCES})
target_link_libraries(wefe_tests PRIVATE WEFE::wefe)
target_include_directories(wefe_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(wefe_tests PRIVATE
    WEFE_TEST_FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
set_target_properties(wefe_tests PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)

if(MSVC)
    target_compile_options(wefe_tests PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(wefe_tests PRIVATE -Wall -Wextra)
endif()

add_test(NAME wefe_tests COMMAND wefe_tests)
