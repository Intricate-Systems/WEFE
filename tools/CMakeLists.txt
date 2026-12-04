add_executable(wefe-tool wefe-cli.cpp)
target_link_libraries(wefe-tool PRIVATE WEFE::wefe)
set_target_properties(wefe-tool PROPERTIES OUTPUT_NAME wefe CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)

if(MSVC)
    target_compile_options(wefe-tool PRIVATE /W4 /utf-8)
else()
    target_compile_options(wefe-tool PRIVATE -Wall -Wextra)
endif()
