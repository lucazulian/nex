cmake_minimum_required(VERSION 3.20)
project(nex VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug)
endif()

set(NEX_SANITIZE "" CACHE STRING "Sanitizers to enable, e.g. 'address,undefined' or 'thread'")
option(NEX_WERROR "Treat warnings as errors" OFF)
option(NEX_LIBFUZZER "Link fuzz targets against libFuzzer (needs upstream clang)" OFF)
set(NEX_APP "AUTO" CACHE STRING "Build the graphical application: AUTO, ON or OFF")
set(NEX_RENDERER "AUTO" CACHE STRING
    "What the application draws with: AUTO (Metal on macOS, OpenGL elsewhere), METAL or OPENGL")

add_compile_definitions(_POSIX_C_SOURCE=200809L _DARWIN_C_SOURCE _DEFAULT_SOURCE)
add_compile_options(-Wall -Wextra -Wshadow -Wstrict-prototypes -Wmissing-prototypes
                    -Wno-unused-parameter -fno-omit-frame-pointer)
if(NEX_WERROR)
  add_compile_options(-Werror)
endif()
if(NEX_SANITIZE)
  add_compile_options(-fsanitize=${NEX_SANITIZE} -fno-sanitize-recover=all)
  add_link_options(-fsanitize=${NEX_SANITIZE})
endif()
if(NEX_LIBFUZZER)
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

find_package(Threads REQUIRED)
include_directories(src)
include(cmake/embed.cmake)

# --- Headless modules: never link graphics. ---------------------------------

add_library(nex_base STATIC
  src/base/arena.c src/base/array.c src/base/str.c src/base/map.c
  src/base/utf8.c src/base/grapheme.c src/base/pool.c src/base/json.c src/base/keys.c
  src/base/png.c src/base/svg.c)
target_link_libraries(nex_base PUBLIC Threads::Threads m)

# The headless half of the platform layer: files, clock, crash reports, and live capture.
add_library(nex_os STATIC src/platform/os.c src/platform/crash.c src/platform/capture.c)
target_link_libraries(nex_os PUBLIC nex_base)

# What Nex measures about itself: metrics, the event log, hang and crash reports.
add_library(nex_telemetry STATIC src/telemetry/telemetry.c src/telemetry/diagnostics.c)
target_link_libraries(nex_telemetry PUBLIC nex_os)

# What the network says: addresses, frames, capture files, filters, services, MaxMind DBs.
add_library(nex_net STATIC src/net/addr.c src/net/packet.c src/net/pcap.c src/net/filter.c
  src/net/services.c src/net/mmdb.c src/net/dissect.c src/net/craft.c)
target_link_libraries(nex_net PUBLIC nex_base)

# What a capture has seen, its settings, its sources and the themes.
add_library(nex_traffic STATIC src/traffic/traffic.c src/traffic/settings.c src/traffic/demo.c
  src/traffic/engine.c src/traffic/stream.c src/look/theme.c)
target_link_libraries(nex_traffic PUBLIC nex_net nex_os nex_telemetry)

# --- Tests ----------------------------------------------------------------------

add_executable(nex_tests
  tests/test_main.c tests/prop.c tests/test_prop.c
  tests/test_addr.c tests/test_packet.c tests/test_pcap.c tests/test_filter.c
  tests/test_services.c tests/test_mmdb.c tests/test_traffic.c tests/test_settings.c
  tests/test_demo.c tests/test_engine.c tests/test_theme.c tests/test_properties.c tests/test_telemetry.c tests/test_dissect.c tests/test_stream.c)
target_compile_definitions(nex_tests PRIVATE NEX_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
target_link_libraries(nex_tests PRIVATE nex_traffic)
enable_testing()
add_test(NAME unit COMMAND nex_tests)
# The mutation testing tool's own tests (its tokenizer and operators), when Python is there.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME mutate_selftest COMMAND Python3::Interpreter ${CMAKE_SOURCE_DIR}/tools/mutate.py --self-test)
endif()

# Writes a capture of the demo's traffic: the sample the smoke test and the documentation use.
add_executable(nex_sample tests/make_sample.c)
target_link_libraries(nex_sample PRIVATE nex_traffic)

# --- Fuzz targets -------------------------------------------------------------
# Each target defines LLVMFuzzerTestOneInput. With NEX_LIBFUZZER they are real
# libFuzzer binaries; otherwise fuzz/fuzz_main.c drives them with random input.

foreach(target packet pcap filter mmdb settings json telemetry dissect)
  add_executable(fuzz_${target} fuzz/fuzz_${target}.c)
  target_include_directories(fuzz_${target} PRIVATE fuzz)
  target_link_libraries(fuzz_${target} PRIVATE nex_traffic)
  if(NEX_LIBFUZZER)
    target_compile_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
    target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
  else()
    target_sources(fuzz_${target} PRIVATE fuzz/fuzz_main.c)
    add_test(NAME fuzz_${target} COMMAND fuzz_${target} --seconds 3)
  endif()
endforeach()

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
  get_property(all_tests DIRECTORY PROPERTY TESTS)
  set_tests_properties(${all_tests} PROPERTIES
    ENVIRONMENT "ASAN_OPTIONS=detect_stack_use_after_return=0")
endif()

# --- Graphical application (modules platform/window, gfx, app) --------------

if(NOT NEX_APP STREQUAL "OFF")
  find_package(PkgConfig)
  if(PkgConfig_FOUND)
    pkg_check_modules(SDL3 IMPORTED_TARGET sdl3)
    pkg_check_modules(FREETYPE IMPORTED_TARGET freetype2)
    pkg_check_modules(HARFBUZZ IMPORTED_TARGET harfbuzz)
  endif()
  if(NEX_RENDERER STREQUAL "AUTO")
    if(APPLE)
      set(NEX_USE_METAL ON)
    else()
      set(NEX_USE_METAL OFF)
    endif()
  elseif(NEX_RENDERER STREQUAL "METAL")
    if(NOT APPLE)
      message(FATAL_ERROR "NEX_RENDERER=METAL needs macOS")
    endif()
    set(NEX_USE_METAL ON)
  elseif(NEX_RENDERER STREQUAL "OPENGL")
    set(NEX_USE_METAL OFF)
  else()
    message(FATAL_ERROR "NEX_RENDERER is AUTO, METAL or OPENGL, not ${NEX_RENDERER}")
  endif()
  if(NEX_USE_METAL)
    set(NEX_GPU_NAME "Metal")
    set(NEX_GPU_FOUND ON)
  else()
    set(NEX_GPU_NAME "OpenGL")
    find_package(OpenGL)
    set(NEX_GPU_FOUND ${OpenGL_FOUND})
  endif()
  if(SDL3_FOUND AND FREETYPE_FOUND AND HARFBUZZ_FOUND AND NEX_GPU_FOUND)
    set(NEX_BUILD_APP ON)
  elseif(NEX_APP STREQUAL "ON")
    message(FATAL_ERROR "NEX_APP=ON needs SDL3, FreeType, HarfBuzz and ${NEX_GPU_NAME}")
  else()
    message(STATUS
            "SDL3/FreeType/HarfBuzz/${NEX_GPU_NAME} not all found: building headless only")
  endif()
endif()

if(NEX_BUILD_APP)
  add_library(nex_window STATIC src/platform/window_sdl.c)
  target_link_libraries(nex_window PUBLIC nex_os PkgConfig::SDL3)
  if(APPLE)
    enable_language(OBJC)
    target_sources(nex_window PRIVATE src/platform/cocoa.m)
    set_source_files_properties(src/platform/cocoa.m PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    target_link_libraries(nex_window PUBLIC "-framework Cocoa" "-framework ImageIO"
                          "-framework QuartzCore" "-framework UserNotifications")
  endif()

  add_library(nex_gfx STATIC src/gfx/batch.c src/gfx/font.c)
  target_link_libraries(nex_gfx PUBLIC nex_base PkgConfig::FREETYPE PkgConfig::HARFBUZZ)
  if(NEX_USE_METAL)
    enable_language(OBJC)
    target_sources(nex_gfx PRIVATE src/gfx/renderer_metal.m)
    set_source_files_properties(src/gfx/renderer_metal.m PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    target_link_libraries(nex_gfx PUBLIC "-framework Metal" "-framework QuartzCore"
                          "-framework Foundation" "-framework CoreGraphics")
    target_compile_definitions(nex_window PRIVATE NEX_METAL)
  else()
    target_sources(nex_gfx PRIVATE src/gfx/renderer.c)
    target_link_libraries(nex_gfx PUBLIC OpenGL::GL)
    target_compile_definitions(nex_gfx PUBLIC GL_SILENCE_DEPRECATION)
  endif()

  # The interface's icons, all Nex's own (most of them Wye's).
  file(GLOB icon_files CONFIGURE_DEPENDS icons/*.svg)
  set(icon_args)
  set(icon_list "// Generated by CMakeLists.txt. Do not edit.\n#define UI_ICON_FILES(X)")
  foreach(file ${icon_files})
    get_filename_component(name ${file} NAME_WE)
    list(APPEND icon_args k_icon_${name} ${file})
    string(APPEND icon_list " \\\n    X(${name})")
  endforeach()
  embed_text(${CMAKE_BINARY_DIR}/embedded_icons.c ${icon_args})
  file(WRITE ${CMAKE_BINARY_DIR}/generated/icon_files.h.tmp "${icon_list}\n")
  configure_file(${CMAKE_BINARY_DIR}/generated/icon_files.h.tmp
                 ${CMAKE_BINARY_DIR}/generated/icon_files.h COPYONLY)

  add_executable(nex src/app/main.c src/app/ui.c src/app/icons.c src/app/icon.c
                 src/app/about.c src/app/panels.c src/app/start.c src/app/overview.c
                 src/app/inspect.c src/app/notices.c src/app/settings_view.c
                 src/app/actions.c src/app/session.c src/app/script.c src/app/perf.c
                 src/app/telemetry.c
                 ${CMAKE_BINARY_DIR}/embedded_icons.c)
  if(CMAKE_BUILD_TYPE MATCHES "^Rel" AND NOT NEX_SANITIZE)
    set(channel "release")
  else()
    set(channel "debug")
  endif()
  add_custom_target(nex_version
    COMMAND ${CMAKE_COMMAND} -DSOURCE_DIR=${CMAKE_SOURCE_DIR} -DVERSION=${PROJECT_VERSION}
            -DCHANNEL=${channel} -DOUTPUT=${CMAKE_BINARY_DIR}/generated/version.h
            -P ${CMAKE_SOURCE_DIR}/cmake/version.cmake
    BYPRODUCTS ${CMAKE_BINARY_DIR}/generated/version.h
    COMMENT "Looking up the commit" VERBATIM)
  add_dependencies(nex nex_version)
  target_include_directories(nex PRIVATE ${CMAKE_BINARY_DIR}/generated)
  target_link_libraries(nex PRIVATE nex_traffic nex_window nex_gfx)
endif()
