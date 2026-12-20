# Épinglé au digest de jammy-20231211.1 = glibc 2.35-0ubuntu3.5 (11 déc. 2023),
# la version que visent les offsets de l'exploit. NE PAS repasser sur le tag
# flottant ubuntu:22.04 : il dérive (ex. 3.19 au 2 déc. 2026) et casse les offsets.
FROM ubuntu:22.04@sha256:bbf3d1baa208b7649d1d0264ef7d522e1dc0deeeaaf6085bf8e4618867f03494 AS app
FROM pwn.red/jail

COPY --from=app / /srv
COPY dist/heap-to-loader /srv/app/run
COPY dist/libc.so.6 /srv/app/libc.so.6
COPY dist/ld-linux-x86-64.so.2 /srv/app/ld-linux-x86-64.so.2
COPY ./flag.txt /srv/app/flag.txt

RUN chmod +x /srv/app/run

ENV JAIL_PORT=1447 JAIL_MEM=128M JAIL_ENV_NUM=5 JAIL_PID=20 JAIL_TIME=600
