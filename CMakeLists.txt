cmake_minimum_required(VERSION 3.21)

project(ZastitaInformacija LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(Qt6_DIR "C:/Qt/6.12.1/msvc2022_64/lib/cmake/Qt6")

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)

qt_standard_project_setup()

qt_add_executable(ZastitaInformacija
    main.cpp
    gui/mainwindow.h
    gui/mainwindow.cpp
    algorithms/bifid.cpp
    algorithms/bifid.h
    algorithms/rc6.h
    algorithms/rc6.cpp
    network/tcpserver.cpp
    network/tcpserver.h
    network/tcpclient.cpp
    network/tcpclient.h
    network/tcpframing.h
)

target_link_libraries(ZastitaInformacija
    PRIVATE Qt6::Widgets Qt6::Network
)