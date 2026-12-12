cmake_minimum_required(VERSION 3.15)
project(libgeo VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(LIBGEO_BUILD_SHARED "Build shared libgeo" ON)
option(LIBGEO_BUILD_STATIC "Build static libgeo" OFF)
option(LIBGEO_BUILD_TESTS "Build libgeo unit tests" OFF)
option(LIBGEO_HARDEN_BUILD "Enable compiler and linker hardening flags for libgeo" ON)

if(LIBGEO_HARDEN_BUILD AND UNIX AND NOT APPLE AND
   CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        $<$<COMPILE_LANGUAGE:C>:-fstack-protector-strong>
        $<$<COMPILE_LANGUAGE:CXX>:-fstack-protector-strong>
    )
    add_compile_definitions(
        $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=2>
    )
    add_link_options(
        -Wl,-z,relro
        -Wl,-z,now
        -Wl,-z,noexecstack
    )
endif()

find_package(OpenSSL REQUIRED)

set(GEOCOIN_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(BUILD_QT_GUI OFF CACHE BOOL "" FORCE)
add_subdirectory(${GEOCOIN_ROOT} ${CMAKE_CURRENT_BINARY_DIR}/geocoin EXCLUDE_FROM_ALL)

set(LIBGEO_PUBLIC_HEADERS
    include/libgeo/libgeo.h
)

set(LIBGEO_SOURCES
    src/libgeo.cpp
)

if(LIBGEO_BUILD_SHARED)
    add_library(geo SHARED ${LIBGEO_SOURCES} ${LIBGEO_PUBLIC_HEADERS})
    target_compile_definitions(geo PRIVATE LIBGEO_EXPORTS)
    target_include_directories(geo
        PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/include
        PRIVATE
            ${GEOCOIN_ROOT}/include
    )
    target_link_libraries(geo PRIVATE geocoin_core geocoin_crypto geocoin_wallet OpenSSL::Crypto)
    set_target_properties(geo PROPERTIES OUTPUT_NAME "geo")
    if(WIN32)
        set_target_properties(geo PROPERTIES PREFIX "" IMPORT_PREFIX "" IMPORT_SUFFIX ".lib")
    endif()
endif()

if(LIBGEO_BUILD_STATIC)
    add_library(geo_static STATIC ${LIBGEO_SOURCES} ${LIBGEO_PUBLIC_HEADERS})
    target_compile_definitions(geo_static PUBLIC LIBGEO_STATIC)
    target_include_directories(geo_static
        PUBLIC
            ${CMAKE_CURRENT_SOURCE_DIR}/include
        PRIVATE
            ${GEOCOIN_ROOT}/include
    )
    target_link_libraries(geo_static PRIVATE geocoin_core geocoin_crypto geocoin_wallet OpenSSL::Crypto)
    if(WIN32)
        set_target_properties(geo_static PROPERTIES OUTPUT_NAME "geo_static")
    else()
        set_target_properties(geo_static PROPERTIES OUTPUT_NAME "geo")
    endif()
endif()

if(LIBGEO_BUILD_TESTS)
    enable_testing()
    add_executable(test_libgeo tests/test_libgeo.cpp)
    target_include_directories(test_libgeo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(TARGET geo)
        target_link_libraries(test_libgeo PRIVATE geo)
    elseif(TARGET geo_static)
        target_link_libraries(test_libgeo PRIVATE geo_static)
    else()
        message(FATAL_ERROR "LIBGEO_BUILD_TESTS requires LIBGEO_BUILD_SHARED or LIBGEO_BUILD_STATIC")
    endif()
    add_test(NAME test_libgeo COMMAND test_libgeo)
endif()

install(FILES ${LIBGEO_PUBLIC_HEADERS} DESTINATION include/libgeo)
if(TARGET geo)
    install(TARGETS geo
        LIBRARY DESTINATION lib
        ARCHIVE DESTINATION lib
        RUNTIME DESTINATION bin
    )
endif()
if(TARGET geo_static)
    install(TARGETS geo_static
        ARCHIVE DESTINATION lib
    )
endif()
