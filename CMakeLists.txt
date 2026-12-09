
cmake_minimum_required(VERSION 3.21)

project(ZastitaInformacija LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(Qt6_DIR "C:/Qt/6.12.1/msvc2022_64/lib/cmake/Qt6")

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)

qt_standard_project_setup()

# Glavna GUI aplikacija
qt_add_executable(ZastitaInformacija
    main.cpp

    gui/mainwindow.h
    gui/mainwindow.cpp

    algorithms/bifid.cpp
    algorithms/rc6.cpp
    algorithms/sha1.cpp

    files/filetransfer.h
    files/filetransfer.cpp

    network/tcpserver.cpp
    network/tcpserver.h
    network/tcpclient.cpp
    network/tcpclient.h
    network/tcpframing.h
)

target_link_libraries(ZastitaInformacija
    PRIVATE Qt6::Widgets Qt6::Network
)

# Poseban SHA-1 test
qt_add_executable(TestSHA1
    tests/test_sha1.cpp
    algorithms/sha1.cpp
    algorithms/sha1.h
)

target_link_libraries(TestSHA1
    PRIVATE Qt6::Core
)

# Testiranje razmene datoteka
qt_add_executable(TestFileTransfer
    tests/test_filetransfer.cpp

    files/filetransfer.cpp
    files/filetransfer.h

    algorithms/bifid.cpp
    algorithms/bifid.h

    algorithms/rc6.cpp
    algorithms/rc6.h

    algorithms/sha1.cpp
    algorithms/sha1.h
)

target_link_libraries(TestFileTransfer
    PRIVATE Qt6::Core
)

# Testiranje RC6 algoritma
qt_add_executable(TestRC6
    tests/test_rc6.cpp

    algorithms/rc6.cpp
    algorithms/rc6.h
)

target_link_libraries(TestRC6
    PRIVATE Qt6::Core
)
