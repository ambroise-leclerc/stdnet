cmake_minimum_required(VERSION 3.25)
project(stdnet VERSION 0.2.0 LANGUAGES CXX
        DESCRIPTION "A prospective C++29 <network> header built on std::execution")

set(STDNET_IS_TOP_LEVEL ${PROJECT_IS_TOP_LEVEL})
option(STDNET_BUILD_TESTS "Build stdnet tests" ${STDNET_IS_TOP_LEVEL})
option(STDNET_BUILD_EXAMPLES "Build stdnet examples" ${STDNET_IS_TOP_LEVEL})
option(STDNET_BUILD_BENCH "Build the benchmark suite (fetches Asio)" OFF)
option(STDNET_USE_STDEXEC "Use NVIDIA stdexec even if the standard library provides std::execution" OFF)
set(STDNET_STDEXEC_TAG "fc5937a544db908edbde37c9aa67b8d308e6a788" CACHE STRING "stdexec commit to fetch")

option(STDNET_BUILD_MODULE "Build the named module stdnet (import stdnet;); needs CMake 3.28+ and Ninja or Visual Studio" OFF)

# Configuration of the library (#34). One configuration per program: the values are written to the
# generated <stdnet/config_site.hpp>, which every header and the module unit include, and they name
# the configuration namespace (stdnet::inline cfg_...), so mixing configurations fails to link.
set(STDNET_BACKEND "auto" CACHE STRING "Reactor backend: auto (epoll on Linux, poll on other POSIX, WSAPoll on Windows) or poll")
set_property(CACHE STDNET_BACKEND PROPERTY STRINGS auto poll)
set(STDNET_INLINE_DEPTH "0" CACHE STRING "Nested inline completions allowed on one thread (0: every completion is queued, SPEC D3)")
set(STDNET_REACTOR_INTERVAL "256" CACHE STRING "Completions run before the reactor is polled again")
option(STDNET_ENABLE_STATS "Count reactor activity in io_context::stats() (benchmarks)" OFF)
set(STDNET_TLS_ENGINE "builtin" CACHE STRING "TLS engine: builtin (TLS 1.3 client and server extracted from WebFront) or none")
set_property(CACHE STDNET_TLS_ENGINE PROPERTY STRINGS builtin none)
if(NOT STDNET_TLS_ENGINE MATCHES "^(builtin|none)$")
    message(FATAL_ERROR "STDNET_TLS_ENGINE must be builtin or none, not '${STDNET_TLS_ENGINE}'")
endif()
if(NOT STDNET_BACKEND MATCHES "^(auto|poll)$")
    message(FATAL_ERROR "STDNET_BACKEND must be auto or poll, not '${STDNET_BACKEND}'")
endif()
foreach(var STDNET_INLINE_DEPTH STDNET_REACTOR_INTERVAL)
    if(NOT ${var} MATCHES "^(0|[1-9][0-9]*)$")
        message(FATAL_ERROR "${var} must be a decimal integer, not '${${var}}'")
    endif()
endforeach()
if(STDNET_REACTOR_INTERVAL EQUAL 0)
    message(FATAL_ERROR "STDNET_REACTOR_INTERVAL must be at least 1")
endif()

add_library(stdnet INTERFACE)
add_library(stdnet::stdnet ALIAS stdnet)
set(STDNET_CONFIG_DIR ${PROJECT_BINARY_DIR}/stdnet-config)
target_include_directories(stdnet INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${STDNET_CONFIG_DIR}>
    $<INSTALL_INTERFACE:include>)
target_compile_features(stdnet INTERFACE cxx_std_23)

find_package(Threads REQUIRED)
target_link_libraries(stdnet INTERFACE Threads::Threads)
if(WIN32)
    target_link_libraries(stdnet INTERFACE ws2_32 bcrypt)
endif()
if(MSVC)
    # Required by stdexec (and by any std::execution implementation relying on __VA_OPT__):
    # they are propagated to every C++ consumer of the library, because the headers cannot be
    # parsed without them. Applied to C++ sources only.
    # /bigobj: a translation unit including <network> (senders, TLS) can exceed the default
    # section limit of COFF objects (C1128).
    target_compile_options(stdnet INTERFACE $<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus /Zc:preprocessor /EHsc /bigobj>)
endif()

# std::execution: use the standard library's when it has senders (__cpp_lib_senders), else stdexec.
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_FLAGS "${CMAKE_CXX20_STANDARD_COMPILE_OPTION}")
set(CMAKE_REQUIRED_DEFINITIONS)
check_cxx_source_compiles("
#include <version>
#if !defined(__cpp_lib_senders)
#error no senders
#endif
int main() {}" STDNET_HAS_STD_SENDERS)

if(STDNET_USE_STDEXEC OR NOT STDNET_HAS_STD_SENDERS)
    if(NOT TARGET STDEXEC::stdexec)
        include(FetchContent)
        FetchContent_Declare(stdexec
            GIT_REPOSITORY https://github.com/NVIDIA/stdexec.git
            GIT_TAG ${STDNET_STDEXEC_TAG}
            GIT_SHALLOW FALSE
            SOURCE_SUBDIR include)
        # Only consume headers. A parent may have declared stdexec with its own CMake project.
        FetchContent_MakeAvailable(stdexec)
        if(NOT TARGET STDEXEC::stdexec)
            add_library(stdnet_stdexec INTERFACE)
            target_include_directories(stdnet_stdexec SYSTEM INTERFACE ${stdexec_SOURCE_DIR}/include)
            target_compile_features(stdnet_stdexec INTERFACE cxx_std_20)
            add_library(STDEXEC::stdexec ALIAS stdnet_stdexec)
        endif()
    endif()
    target_link_libraries(stdnet INTERFACE STDEXEC::stdexec)
    set(STDNET_CONFIG_USE_STDEXEC 1)
else()
    set(STDNET_CONFIG_USE_STDEXEC 0)
endif()

if(STDNET_BACKEND STREQUAL "poll")
    set(STDNET_FORCE_POLL ON)
else()
    set(STDNET_FORCE_POLL OFF)
endif()
if(STDNET_TLS_ENGINE STREQUAL "builtin")
    set(STDNET_CONFIG_TLS_BUILTIN 1)
else()
    set(STDNET_CONFIG_TLS_BUILTIN 0)
endif()
configure_file(cmake/config_site.hpp.in ${STDNET_CONFIG_DIR}/stdnet/config_site.hpp @ONLY)

if(STDNET_BUILD_MODULE)
    if(CMAKE_VERSION VERSION_LESS 3.28)
        message(FATAL_ERROR "STDNET_BUILD_MODULE needs CMake 3.28 or later (C++20 modules)")
    endif()
    # The module unit includes the headers in its global module fragment and exports the public
    # names (src/stdnet.cppm). Consumers link stdnet::module and write `import stdnet;`.
    add_library(stdnet_module STATIC)
    add_library(stdnet::module ALIAS stdnet_module)
    target_sources(stdnet_module PUBLIC FILE_SET CXX_MODULES BASE_DIRS src FILES src/stdnet.cppm)
    target_compile_features(stdnet_module PUBLIC cxx_std_23)
    target_link_libraries(stdnet_module PUBLIC stdnet)
endif()

if(STDNET_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
if(STDNET_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()
if(STDNET_BUILD_BENCH)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "The benchmark suite uses epoll and /proc: Linux only")
    endif()
    add_subdirectory(bench)
endif()

install(DIRECTORY include/ DESTINATION include)
install(FILES ${STDNET_CONFIG_DIR}/stdnet/config_site.hpp DESTINATION include/stdnet)
