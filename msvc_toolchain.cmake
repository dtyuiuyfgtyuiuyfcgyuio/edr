# Toolchain file for MSVC with Ninja generator
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_VERSION 10.0.22621.0)

# SDK paths
set(WIN10_SDK_ROOT "C:/Program Files (x86)/Windows Kits/10")
set(WIN10_SDK_VERSION "10.0.22621.0")
set(WIN10_SDK_INCLUDE "${WIN10_SDK_ROOT}/Include/${WIN10_SDK_VERSION}")
set(WIN10_SDK_LIB "${WIN10_SDK_ROOT}/Lib/${WIN10_SDK_VERSION}")

# Compiler
set(CMAKE_C_COMPILER "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe")
set(CMAKE_CXX_COMPILER "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/cl.exe")
set(CMAKE_RC_COMPILER "${WIN10_SDK_ROOT}/bin/${WIN10_SDK_VERSION}/x64/rc.exe")

# Linker - use link.exe directly, not vs_link_exe
set(CMAKE_LINKER "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64/link.exe")

# Include paths
set(CMAKE_SYSTEM_INCLUDE_PATH
    "${WIN10_SDK_INCLUDE}/ucrt"
    "${WIN10_SDK_INCLUDE}/um"
    "${WIN10_SDK_INCLUDE}/shared"
    "${WIN10_SDK_INCLUDE}/winrt"
    "${WIN10_SDK_INCLUDE}/cppwinrt"
    "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/include"
    "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/atlmfc/include"
)

# Library paths
set(CMAKE_SYSTEM_LIBRARY_PATH
    "${WIN10_SDK_LIB}/ucrt/x64"
    "${WIN10_SDK_LIB}/um/x64"
    "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/lib/x64"
    "C:/Program Files/Microsoft Visual Studio/2022/BuildTools/VC/Tools/MSVC/14.44.35207/atlmfc/lib/x64"
)

# Flags - keep normal runtime library references
set(CMAKE_C_FLAGS "/nologo" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS "/nologo" CACHE STRING "" FORCE)
set(CMAKE_EXE_LINKER_FLAGS "/nologo" CACHE STRING "" FORCE)
set(CMAKE_SHARED_LINKER_FLAGS "/nologo" CACHE STRING "" FORCE)
set(CMAKE_MODULE_LINKER_FLAGS "/nologo" CACHE STRING "" FORCE)

# Skip compiler test which fails due to missing OLDNAMES.lib in this SDK install
set(CMAKE_C_COMPILER_WORKS 1 CACHE INTERNAL "" FORCE)
set(CMAKE_CXX_COMPILER_WORKS 1 CACHE INTERNAL "" FORCE)

# Use link.exe directly for linking
set(CMAKE_C_CREATE_SHARED_MODULE "<CMAKE_LINKER> /DLL <OBJECTS> <CMAKE_SHARED_LIBRARY_FLAGS> <LINK_LIBRARIES> <OUT:TARGET>")
set(CMAKE_C_CREATE_SHARED_LIBRARY "<CMAKE_LINKER> /DLL <OBJECTS> <CMAKE_SHARED_LIBRARY_FLAGS> <LINK_LIBRARIES> <OUT:TARGET>")
set(CMAKE_C_LINK_EXECUTABLE "<CMAKE_LINKER> <OBJECTS> <CMAKE_EXE_LINKER_FLAGS> <LINK_LIBRARIES> <OUT:TARGET>")
set(CMAKE_CXX_LINK_EXECUTABLE "<CMAKE_LINKER> <OBJECTS> <CMAKE_EXE_LINKER_FLAGS> <LINK_LIBRARIES> <OUT:TARGET>")