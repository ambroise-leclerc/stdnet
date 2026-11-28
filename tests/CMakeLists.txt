add_executable(stdnet_tests test_stdnet.cpp)
target_link_libraries(stdnet_tests PRIVATE stdnet::stdnet)
if(MSVC)
    target_compile_options(stdnet_tests PRIVATE /W4 /permissive-)
else()
    target_compile_options(stdnet_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME stdnet_tests COMMAND stdnet_tests)
set_tests_properties(stdnet_tests PROPERTIES TIMEOUT 120)

# Feature detection (#34), with the headers and, when built, with the named module.
add_executable(stdnet_features test_features.cpp)
target_link_libraries(stdnet_features PRIVATE stdnet::stdnet)
add_test(NAME stdnet_features COMMAND stdnet_features)
if(STDNET_BUILD_MODULE)
    add_executable(stdnet_features_module test_features.cpp)
    target_link_libraries(stdnet_features_module PRIVATE stdnet::module)
    target_compile_definitions(stdnet_features_module PRIVATE STDNET_TEST_MODULE)
    set_target_properties(stdnet_features_module PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME stdnet_features_module COMMAND stdnet_features_module)
endif()

# Mixing configurations fails to link (#34). The same two sources with one configuration link (the
# control); with STDNET_INLINE_DEPTH changed in one of them, the build of the target must fail on
# an unresolved stdnet symbol (or MSVC's detect_mismatch).
add_executable(stdnet_config_match config_mismatch/a.cpp config_mismatch/b.cpp)
target_link_libraries(stdnet_config_match PRIVATE stdnet::stdnet)
math(EXPR STDNET_OTHER_INLINE_DEPTH "${STDNET_INLINE_DEPTH} + 1")
add_library(stdnet_config_other OBJECT config_mismatch/a.cpp)
target_link_libraries(stdnet_config_other PRIVATE stdnet::stdnet)
target_compile_definitions(stdnet_config_other PRIVATE STDNET_INLINE_DEPTH=${STDNET_OTHER_INLINE_DEPTH})
set_target_properties(stdnet_config_other PROPERTIES EXCLUDE_FROM_ALL ON)
add_executable(stdnet_config_mismatch config_mismatch/b.cpp $<TARGET_OBJECTS:stdnet_config_other>)
target_link_libraries(stdnet_config_mismatch PRIVATE stdnet::stdnet)
set_target_properties(stdnet_config_mismatch PROPERTIES EXCLUDE_FROM_ALL ON)
add_test(NAME stdnet_config_mismatch_fails_to_link
         COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target stdnet_config_mismatch --config $<CONFIG>)
set_tests_properties(stdnet_config_mismatch_fails_to_link PROPERTIES
    PASS_REGULAR_EXPRESSION "undefined reference to `pending\\(stdnet::cfg_|unresolved external symbol.*pending.*stdnet::cfg_|LNK2038.*stdnet_config|Undefined symbols.*pending\\(stdnet::cfg_|undefined symbol: pending\\(stdnet::cfg_"
    TIMEOUT 300)

# Every public header compiles on its own and declares its entities in the configuration namespace
# (a header that opened the namespace before the configuration macros were defined would declare
# them in `stdnet::STDNET_CONFIG_NAMESPACE`). Built, not run.
file(GLOB STDNET_PUBLIC_HEADERS RELATIVE ${PROJECT_SOURCE_DIR}/include
     ${PROJECT_SOURCE_DIR}/include/stdnet/*.hpp)
list(APPEND STDNET_PUBLIC_HEADERS network)
set(STDNET_HEADER_TUS)
foreach(header ${STDNET_PUBLIC_HEADERS})
    string(MAKE_C_IDENTIFIER ${header} id)
    set(tu ${CMAKE_CURRENT_BINARY_DIR}/standalone/${id}.cpp)
    file(CONFIGURE OUTPUT ${tu} CONTENT "#include <${header}>
// Fails if the header declared a namespace literally named STDNET_CONFIG_NAMESPACE.
#pragma push_macro(\"STDNET_CONFIG_NAMESPACE\")
#undef STDNET_CONFIG_NAMESPACE
namespace stdnet { struct STDNET_CONFIG_NAMESPACE; }
#pragma pop_macro(\"STDNET_CONFIG_NAMESPACE\")
int stdnet_standalone_${id}() { return 0; }
")
    list(APPEND STDNET_HEADER_TUS ${tu})
endforeach()
add_library(stdnet_standalone_headers OBJECT ${STDNET_HEADER_TUS})
target_link_libraries(stdnet_standalone_headers PRIVATE stdnet::stdnet)
