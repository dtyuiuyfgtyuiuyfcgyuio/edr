@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" amd64 10.0.22621.0 >nul 2>&1
cmake --build build-0922-netkey --target edr_native_tests >> _runtests.log 2>&1
copy /y build-0922-netkey\edr_native_tests.exe _probe_out\nt_verify.exe >nul 2>&1
cd build-0922-netkey
..\_probe_out\nt_verify.exe > ..\_test_team.log 2>&1
echo TESTS_EXIT=%ERRORLEVEL% >> ..\_test_team.log
cd ..
echo DONE >> _runtests.log
