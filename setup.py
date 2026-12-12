import sys
from setuptools import setup
from pybind11.setup_helpers import Pybind11Extension, build_ext

extra_compile_args = ["/O2", "/std:c++17"] if sys.platform == "win32" else ["-O3", "-std=c++17"]

ext_modules = [
    Pybind11Extension(
        "stego_cpp",
        ["cpp/stego_engine.cpp"],
        extra_compile_args=extra_compile_args,
    ),
]

setup(
    name="stego_cpp",
    version="0.1.0",
    ext_modules=ext_modules,
    cmdclass={"build_ext": build_ext},
)