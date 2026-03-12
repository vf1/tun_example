
build:
  go build -C ./cmd/tun_tun -o ../../bin/tun_tun

run: build
  cd bin && ./tun_tun
