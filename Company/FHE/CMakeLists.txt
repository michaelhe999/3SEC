
cmake_minimum_required(VERSION 3.16)

project(CompanyFHE LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(OpenFHE CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

# Homebrew OpenMP library
set(OPENMP_LIBRARY_DIR "/opt/homebrew/opt/libomp/lib")

link_directories(${OPENMP_LIBRARY_DIR})

# Ensure the linker can find libomp
set(CMAKE_EXE_LINKER_FLAGS
    "${CMAKE_EXE_LINKER_FLAGS} -L${OPENMP_LIBRARY_DIR}"
)

set(CMAKE_SHARED_LINKER_FLAGS
    "${CMAKE_SHARED_LINKER_FLAGS} -L${OPENMP_LIBRARY_DIR}"
)

include_directories(
    /usr/local/include
    /usr/local/include/openfhe
    /usr/local/include/openfhe/pke
    /usr/local/include/openfhe/core
    /usr/local/include/openfhe/binfhe
)

link_directories(${OpenFHE_LIBDIR})

set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${OpenFHE_CXX_FLAGS}")

add_executable(company_encrypt company_encrypt.cpp)
add_executable(provider_evaluate provider_evaluate.cpp)
add_executable(company_decrypt company_decrypt.cpp)

foreach(target company_encrypt provider_evaluate company_decrypt)
# foreach(target company_encrypt)
    target_link_libraries(${target} PRIVATE
        ${OpenFHE_SHARED_LIBRARIES}
        nlohmann_json::nlohmann_json
    )
endforeach()
