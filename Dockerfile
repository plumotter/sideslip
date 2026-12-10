FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        cmake \
        make \
        mingw-w64 \
        python3 \
        python3-pip \
    && rm -rf /var/lib/apt/lists/*

RUN pip3 install --no-cache-dir --break-system-packages pefile

WORKDIR /src
COPY . /src
RUN chmod +x build.sh build.py

#with no args just prints build options
# Mount a payload and an output directory to produce an artifact
#   docker run --rm -v "$PWD:/w" -v "$PAYLOAD:/p/payload.bin:ro" sideslip \
#       bash /src/build.sh /p/payload.bin /w/out.dll
CMD ["bash", "build.sh"]
