# Experiment-only. Pinned emsdk image (digest) plus a newer CMake: the image ships CMake 3.22, the project needs >= 3.25.
FROM emscripten/emsdk@sha256:90b757eb11fa9a0e3ce4d2d9f76d932a56018e4accc37b5a28b2783751e60eb7
RUN pip3 install --no-cache-dir cmake==3.31.6 ninja==1.11.1.4
