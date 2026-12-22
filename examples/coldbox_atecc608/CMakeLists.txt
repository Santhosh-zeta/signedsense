cmake_minimum_required(VERSION 3.22)
set(EXTRA_COMPONENT_DIRS ../../components/signedsense ../../components/signedsense_atecc608 ../common/coldbox_app)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(coldbox_atecc608)
