# CMakeLists.txt
#
# Build instructions for VSCP Works.
#
# Copyright (c) 2000-2025 Åke Hedman, the VSCP Project
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
# 
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
# 
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
# VSCP_PATH - set to path to local vscp repository. Default is "../vscp". Set with
# -DVSCP_PATH="path"
#

cmake_minimum_required(VERSION 3.16)
project(vscpl2drv-websrv LANGUAGES CXX C)

# Third-party sources (formerly git submodules)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/dependencies.cmake)
set(PACKAGE_AUTHOR "Ake Hedman, the VSCP Project")

# Version settings, from src/version.h (the version the driver reports), so
# the packages and the driver always have the same version
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/src/version.h" _version_h)
foreach(_part MAJOR MINOR RELEASE)
  if(NOT _version_h MATCHES "#define[ \t]+${_part}_VERSION[ \t]+([0-9]+)")
    message(FATAL_ERROR "${_part}_VERSION not found in src/version.h")
  endif()
  set(_v_${_part} "${CMAKE_MATCH_1}")
endforeach()
if(NOT DEFINED MAJOR_VERSION)
    SET(MAJOR_VERSION "${_v_MAJOR}")
endif()
if(NOT DEFINED MINOR_VERSION)
    SET(MINOR_VERSION "${_v_MINOR}")
endif()
if(NOT DEFINED PATCH_VERSION)
    SET(PATCH_VERSION "${_v_RELEASE}")
endif()
message(STATUS "vscpl2drv-websrv version ${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}")

# Prevent abi warnings in nlohmann
SET(GCC_VSCP_COMPILE_FLAGS "-Wno-psabi")
# Profiling
#SET(GCC_VSCP_LINK_FLAGS    "-lgcov")

SET(CPACK_PACKAGE_DESCRIPTION "VSCP driver for webserver server")
SET(CPACK_PACKAGE_DESCRIPTION_SUMMARY "VSCP level II Driver for VSCP that export a server interface for http/https")
SET(CPACK_PACKAGE_VENDOR "the VSCP Project")
SET(CPACK_PACKAGE_CONTACT "akhe@vscp.org")

if(NOT DEFINED APP_LOW_NAME)
  set(APP_LOW_NAME "vscpl2drv-websrv")
endif()

if(NOT DEFINED APP_NAME)
  set(APP_NAME "VSCPL2DEV-websrv")
endif()

if(NOT DEFINED APP_URL)
  set(APP_URL "https://github.com/grodansparadis/vscpl2drv-websrv")
endif()

if(NOT DEFINED APP_VERSION)
  set(APP_VERSION "${MAJOR_VERSION}.${MINOR_VERSION}.${PATCH_VERSION}")
endif()

# Man build and install
if(NOT DEFINED WIN32)
  add_subdirectory(man)
endif()

option(USE_SSL "Use SSL" TRUE)

## --- C++11 build flags ---
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS ON)

# Build locations
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")

option(BUILD_SHARED_LIBS "Build using shared libraries" ON)

# Default location for VSCP level II drivers
set(VSCP_LEVEL2_DRV_DIR /var/lib/vscp/drivers/level2/)



# Generate position-independent code (-fPIC on UNIX)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# --- System Libraries ---
include(GNUInstallDirs)

# --- Path to vscp --- 
if (NOT DEFINED VSCP_PATH)
  set (VSCP_PATH "${PROJECT_SOURCE_DIR}/../vscp/")
endif()

if(WIN32)
	add_definitions(-D_CRT_SECURE_NO_WARNINGS)
    add_definitions(-DWIN32_LEAN_AND_MEANS)
    add_definitions(-DOPENSSL_API_1_1)
    add_definitions(-D_POSIX_C_SOURCE)    
    add_definitions(-DVCPKG_TARGET_TRIPLET=x64-windows)
    set(CMAKE_WINDOWS_EXPORT_ALL_SYMBOLS ON)
    set(LIBS_SYSTEM ws2_32)
elseif(UNIX)
    set(LIBS_SYSTEM c stdc++)
endif()

#   ===========================  cpack  ===========================
IF(EXISTS "${CMAKE_ROOT}/Modules/CPack.cmake")
  INCLUDE(InstallRequiredSystemLibraries)

  IF(WIN32)
    SET(CPACK_SET_DESTDIR OFF)
  ELSE()
    SET(CPACK_SET_DESTDIR ON)
    SET(CPACK_PACKAGING_INSTALL_PREFIX "/var/lib/vscp/drivers")
  ENDIF()

  IF(WIN32)
    SET(CPACK_GENERATOR "NSIS" "ZIP")
  ELSE()
    SET(CPACK_GENERATOR "DEB" "RPM" "TGZ" "ZIP")
  ENDIF()
  
  set(CPACK_PACKAGE_NAME ${APP_LOW_NAME})
  set(CPACK_PACKAGE_INSTALL_REGISTRY_KEY ${APP_NAME})


  SET(CPACK_PACKAGE_VERSION_MAJOR "${MAJOR_VERSION}")
  SET(CPACK_PACKAGE_VERSION_MINOR "${MINOR_VERSION}")
  SET(CPACK_PACKAGE_VERSION_PATCH "${PATCH_VERSION}")
  SET(CPACK_PACKAGE_FILE_NAME "${CMAKE_PROJECT_NAME}_${MAJOR_VERSION}.${MINOR_VERSION}.${CPACK_PACKAGE_VERSION_PATCH}")
  SET(CPACK_SOURCE_PACKAGE_FILE_NAME "${CMAKE_PROJECT_NAME}_${MAJOR_VERSION}.${MINOR_VERSION}.${CPACK_PACKAGE_VERSION_PATCH}")
#  SET(CPACK_IGNORE_FILES "\\.psd$;/CVS/;/\\.svn/;/\\.git/;\\.swp$;/CMakeLists.txt.user;\\.#;/#;\\.tar.gz$;/CMakeFiles/;CMakeCache.txt;\\.qm$;/build/;\\.diff$;.DS_Store'")
#  set(CPACK_SOURCE_IGNORE_FILES ${CPACK_IGNORE_FILES})

  SET(CPACK_NSIS_INSTALLED_ICON_NAME "${APP_LOW_NAME}.ico")
  SET(CPACK_NSIS_HELP_LINK ${APP_URL})
  SET(CPACK_NSIS_URL_INFO_ABOUT ${APP_URL})

  IF(NOT DEFINED WIN32)
    # The runtime libraries the driver is linked with (libssl, libexpat ...)
    SET(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    SET(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
    SET(CPACK_DEBIAN_PACKAGE_SECTION "network")
    SET(CPACK_DEBIAN_ARCHITECTURE ${CMAKE_SYSTEM_PROCESSOR})
  ENDIF()

  SET(CPACK_COMPONENTS_ALL Libraries ApplicationData)

  # Configure file with custom definitions for NSIS.
  configure_file(
    ${PROJECT_SOURCE_DIR}/resources/nsis/NSIS.definitions.nsh.in
    ${CMAKE_CURRENT_BINARY_DIR}/resources/nsis/NSIS.definitions.nsh
  )

  # Load packaging facilities.
  INCLUDE(CPack)
 
ENDIF(EXISTS "${CMAKE_ROOT}/Modules/CPack.cmake")

set(CMAKE_INCLUDE_CURRENT_DIR ON)

# pthreads
set (THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

#openssl
find_package(OpenSSL REQUIRED)

# Windows Libs
if (WIN32)
    #find_package(pthreads REQUIRED)

    # Expat C library
    find_package(expat CONFIG REQUIRED)
else()

endif()

# mdf.cpp parses MDF files with expat and downloads them with curl
if(NOT WIN32)
    find_package(EXPAT REQUIRED)
endif()
find_package(CURL REQUIRED)


# Set sockettcp build flags
string(FIND "${OPENSSL_VERSION}" "1.1." SSL_VER_POS)
if(${SSL_VER_POS})
    add_definitions(-DOPENSSL_API_1_0)
else()
    add_definitions(-DOPENSSL_API_1_1)
endif()

# Civetweb defines
#add_definitions(-DDEBUG_TRACE)
add_definitions(-DUSE_IPV6)
add_definitions(-DUSE_WEBSOCKET)
add_definitions(-DLUA_COMPAT_ALL)
add_definitions(-DUSE_LUA)
add_definitions(-DUSE_LUA_SQLITE3)
add_definitions(-DUSE_LUA_FILE_SYSTEM)
add_definitions(-DUSE_DUKTAPE)
add_definitions(-DUSE_SERVER_STATS)
add_definitions(-DUSE_ZLIB)
add_definitions(-DUSE_HTTP2)
add_definitions(-DUSE_4_CGI)
add_definitions(-DUSE_TIMERS)
#add_definitions(-DUSE_X_DOM_SOCKET)

set(RESOURCE_FILES
        README.md
        forms/index.html)

# Add files to library
add_library(vscpl2drv-websrv
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscpl2drv-websrv.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/webobj.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/webobj.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/websocketsrv.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/websocketsrv.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/web_template.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/web_js.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/web_css.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/websrv.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/websrv.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/lua_vscp_func.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/lua_vscp_func.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/lua_vscp_wrkthread.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/lua_vscp_wrkthread.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/restsrv.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/restsrv.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/duktape_vscp_func.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/duktape_vscp_func.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/duktape_vscp_wrkthread.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/duktape_vscp_wrkthread.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/userlist.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/userlist.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/clientlist.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/clientlist.cpp    
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscp.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscpremotetcpif.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscpremotetcpif.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscpdatetime.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscpdatetime.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/guid.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/guid.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/mdf.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/mdf.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscphelper.h
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscphelper.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscphelperlogging.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/vscphelperlogging-forward.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscphelper-common.cpp
    ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/canal.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/sockettcp.h
    ${CMAKE_CURRENT_SOURCE_DIR}/src/vscp-legacy/sockettcp.c
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscpbase64.h
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscpbase64.c
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscp-aes.h
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscp-aes.c
    ${THIRD_PARTY_VSCP_DIR}/src/common/crc.h
    ${THIRD_PARTY_VSCP_DIR}/src/common/crc.c
    ${THIRD_PARTY_VSCP_DIR}/src/common/crc8.h
    ${THIRD_PARTY_VSCP_DIR}/src/common/crc8.c
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscpmd5.h
    ${THIRD_PARTY_VSCP_DIR}/src/common/vscpmd5.c
    ${THIRD_PARTY_CIVETWEB_DIR}/src/civetweb.c
    ${THIRD_PARTY_CIVETWEB_DIR}/src/mod_lua.inl
    ${THIRD_PARTY_MUSTACHE_DIR}/mustache.hpp
    ${THIRD_PARTY_SPDLOG_DIR}/include
    ${THIRD_PARTY_DUKTAPE_DIR}/src/duktape.c
    ${THIRD_PARTY_SQLITE3_DIR}/sqlite3.c
    third_party/lsqlite3.c
    third_party/sqlite3math.c
    third_party/lfs.c
    third_party/LuaXML_lib.c
    third_party/lua_all.c
    

) 

if (WIN32)    
    find_package(pthreads REQUIRED)
    find_path(PTHREAD_INCLUDE_DIR pthread.h)

    include_directories( PUBLIC src/
        src/vscp-legacy/
        ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/  
        ${THIRD_PARTY_VSCP_DIR}/src/common
        ${THIRD_PARTY_MUSTACHE_DIR}
        ${THIRD_PARTY_JSON_DIR}/include
        ${THIRD_PARTY_SPDLOG_DIR}/include
        ${THIRD_PARTY_CIVETWEB_DIR}/src
        ${THIRD_PARTY_CIVETWEB_DIR}/include
        third_party
        ${THIRD_PARTY_LUA_DIR}/src
        ${THIRD_PARTY_LUA_PARENT_DIR}
        ${THIRD_PARTY_DUKTAPE_DIR}/src
        ${THIRD_PARTY_SQLITE3_DIR}
        ${PThreads4W_INCLUDE_DIR}
        ${CMAKE_BINARY_DIR}
        ${OPENSSL_INCLUDE_DIR}
        ${LOCAL_WIN_INCLUDE}
        ${LOCAL_SYSLOG_INCLUDE} )
else()
    include_directories( PUBLIC src/
        src/vscp-legacy/
        ${THIRD_PARTY_VSCP_DIR}/src/vscp/common/  
        ${THIRD_PARTY_VSCP_DIR}/src/common
        ${THIRD_PARTY_MUSTACHE_DIR}
        ${THIRD_PARTY_JSON_DIR}/include
        ${THIRD_PARTY_SPDLOG_DIR}/include
        ${THIRD_PARTY_CIVETWEB_DIR}/src
        ${THIRD_PARTY_CIVETWEB_DIR}/include
        third_party
        ${THIRD_PARTY_LUA_DIR}/src
        ${THIRD_PARTY_LUA_PARENT_DIR}
        ${THIRD_PARTY_DUKTAPE_DIR}/src
        ${THIRD_PARTY_SQLITE3_DIR} 
        ${CMAKE_BINARY_DIR}
        ${OPENSSL_INCLUDE_DIR}
        ${LOCAL_SYSLOG_INCLUDE} )
endif()   

if (WIN32)
    target_link_libraries(vscpl2drv-websrv PRIVATE     
        PThreads4W::PThreads4W_CXXEXC
        OpenSSL::SSL 
        OpenSSL::Crypto
        OpenSSL::SSL OpenSSL::Crypto
        expat::expat
        CURL::libcurl
    )
        
else()
    target_link_libraries(vscpl2drv-websrv PRIVATE     
        m
        dl
        z
        Threads::Threads
        OpenSSL::SSL 
        OpenSSL::Crypto
        ${EXPAT_LIBRARIES}
        CURL::libcurl
    )
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Fail at link time, not when the daemon loads the driver
        target_link_options(vscpl2drv-websrv PRIVATE "-Wl,--no-undefined")
    endif()
endif()

# Install
if(WIN32)
    # Runtime files
    install(TARGETS vscpl2drv-websrv
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    # Dependencies
    file(GLOB deps_files "${CMAKE_BINARY_DIR}/Release/*.dll")
    install(FILES ${deps_files} DESTINATION ${CMAKE_INSTALL_BINDIR})
    # LICENSE
    install(FILES "${CMAKE_BINARY_DIR}/../LICENSE" DESTINATION "${CMAKE_INSTALL_BINDIR}/..")
    # README
    install(FILES "${CMAKE_BINARY_DIR}/../README.md" DESTINATION "${CMAKE_INSTALL_BINDIR}/..")
else()
    install(TARGETS vscpl2drv-websrv
            LIBRARY DESTINATION ${CMAKE_INSTALL_FULL_}${VSCP_LEVEL2_DRV_DIR}
            RUNTIME DESTINATION ${CMAKE_INSTALL_MANDIR}            
            RESOURCE DESTINATION ${CMAKE_INSTALL_FULL_}/var/lib/vscp/vscpd) 
    install(FILES ${CMAKE_SOURCE_DIR}/resources/linux/websrv.json
            ${CMAKE_SOURCE_DIR}/resources/linux/users.json
            DESTINATION "${CMAKE_INSTALL_DATAROOTDIR}/vscpl2drv-websrv/")           
endif()
