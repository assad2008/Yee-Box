cmake_minimum_required(VERSION 3.16)

# ---------------------------------------------------------------------------
# YeeBox build entry
#
# Every board profile has its own SDKCONFIG, build directory, partition table
# and release directory.  Example (after activating ESP-IDF v5.5.4):
#
#   idf.py -B build-s3-n16r8 -D SDKCONFIG=sdkconfig.s3-n16r8 \
#          -D YB_BOARD=s3-n16r8 build
#
# YB_BOARD and IDF_TARGET are validated here.  The signed image's
# esp_app_desc_t.project_name is derived from the board profile (section 2.3).
# ---------------------------------------------------------------------------

if(DEFINED ENV{YB_BOARD} AND NOT "$ENV{YB_BOARD}" STREQUAL "")
    set(_yb_board_default "$ENV{YB_BOARD}")
else()
    set(_yb_board_default "s3-n16r8")
endif()
set(YB_BOARD "${_yb_board_default}" CACHE STRING "YeeBox board profile (s3-n16r8 or esp32-4m)")

if(YB_BOARD STREQUAL "s3-n16r8")
    set(_yb_target "esp32s3")
    set(_yb_project_name "yb-s3-n16r8-p1")
elseif(YB_BOARD STREQUAL "esp32-4m")
    set(_yb_target "esp32")
    set(_yb_project_name "yb-esp32-4m-p1")
else()
    message(FATAL_ERROR "Unsupported YB_BOARD='${YB_BOARD}'. Supported: s3-n16r8, esp32-4m")
endif()

if(NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/boards/${YB_BOARD}/board_config.h")
    message(FATAL_ERROR "Missing board profile directory: boards/${YB_BOARD}")
endif()

# Validate IDF_TARGET against the board profile.  If the caller did not select
# a target, derive it from the board profile so a fresh SDKCONFIG never mixes
# targets.
if(DEFINED ENV{IDF_TARGET} AND NOT "$ENV{IDF_TARGET}" STREQUAL "")
    if(NOT "$ENV{IDF_TARGET}" STREQUAL "${_yb_target}")
        message(FATAL_ERROR
            "Board '${YB_BOARD}' requires IDF_TARGET='${_yb_target}', but IDF_TARGET='$ENV{IDF_TARGET}' was set")
    endif()
else()
    set(ENV{IDF_TARGET} "${_yb_target}")
endif()
set(CMAKE_PROJECT_TARGET "${_yb_target}")

# PROJECT_VER = MAJOR.MINOR.PATCH, each component 0..65535.  It can be fixed at
# build time with the PROJECT_VER environment variable or -DYB_VERSION=x.y.z.
# YB_VERSION is a separate cache entry so changing the version reliably forces
# CMake to regenerate and update the embedded app descriptor.
set(YB_VERSION "" CACHE STRING "YeeBox firmware version override (MAJOR.MINOR.PATCH)")
set(_yb_version "$ENV{PROJECT_VER}")
if(NOT _yb_version)
    set(_yb_version "${YB_VERSION}")
endif()
if(NOT _yb_version)
    set(_yb_version "2.0.0")
endif()
if(NOT _yb_version MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "PROJECT_VER '${_yb_version}' must be MAJOR.MINOR.PATCH")
endif()
string(REPLACE "." ";" _yb_version_parts "${_yb_version}")
foreach(_yb_part ${_yb_version_parts})
    if(_yb_part GREATER 65535)
        message(FATAL_ERROR "PROJECT_VER component ${_yb_part} exceeds 65535")
    endif()
endforeach()
set(PROJECT_VER "${_yb_version}")

# Common defaults first, board profile second (later files win).
set(SDKCONFIG_DEFAULTS
    "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults;${CMAKE_CURRENT_LIST_DIR}/boards/${YB_BOARD}/sdkconfig.defaults"
    CACHE STRING "SDKCONFIG defaults for YeeBox")

set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/components")

# board_config.h is available to every component.
include_directories("${CMAKE_CURRENT_LIST_DIR}/boards/${YB_BOARD}")
add_compile_definitions(YB_BOARD_ID="${YB_BOARD}" YB_PROJECT_NAME="${_yb_project_name}")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(${_yb_project_name})
