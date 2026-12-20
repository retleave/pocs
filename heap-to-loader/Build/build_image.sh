#!/bin/bash
set -e

IMAGE_NAME="heap-to-loader_build"
CONTAINER_NAME="heap-to-loader_temp"
BINARY_NAME="heap-to-loader"
DIST_DIR="../dist"

echo "[+] Building Docker build image..."
docker build -t "$IMAGE_NAME" -f Dockerfile.build .

echo "[+] Creating temporary container..."
docker create --name "$CONTAINER_NAME" "$IMAGE_NAME" > /dev/null

echo "[+] Preparing dist directory..."
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

echo "[+] Copying binary..."
docker cp "$CONTAINER_NAME":/build/"$BINARY_NAME" "$DIST_DIR/$BINARY_NAME"

# libc/ld extraits de l'IMAGE DE BASE ÉPINGLÉE (jammy-20231211.1 = glibc
# 2.35-0ubuntu3.5), PAS du conteneur de build : celui-ci fait `apt-get install
# libc6-dev` qui réupgrade la glibc vers la version courante de l'archive et
# casserait les offsets du solve. On veut figer exactement la 3.5 de 2023.
BASE_IMAGE="ubuntu@sha256:bbf3d1baa208b7649d1d0264ef7d522e1dc0deeeaaf6085bf8e4618867f03494"
BASE_CONTAINER="${CONTAINER_NAME}_base"

echo "[+] Copying libc.so.6 + ld from PINNED base image (glibc 2.35-0ubuntu3.5)..."
docker create --name "$BASE_CONTAINER" "$BASE_IMAGE" > /dev/null
docker cp "$BASE_CONTAINER":/usr/lib/x86_64-linux-gnu/libc.so.6 "$DIST_DIR/libc.so.6"
docker cp "$BASE_CONTAINER":/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 "$DIST_DIR/ld-linux-x86-64.so.2"
docker rm "$BASE_CONTAINER" > /dev/null

echo "[+] Cleaning up..."
docker rm "$CONTAINER_NAME" > /dev/null

echo "[+] Done. Files available in $DIST_DIR:"
ls -lh "$DIST_DIR"

