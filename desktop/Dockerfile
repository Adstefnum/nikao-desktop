# Router mode: a DNS filter for the whole home network (Raspberry Pi, NAS, VPS).
# Build from the repo root:  docker build -f desktop/Dockerfile -t nikao-dns .
# Run:  docker run -d --restart=always -p 53:53/udp -e NIKAO_LINK=<link-code> nikao-dns
# Then set the router's DHCP DNS server to this machine's local IP.
FROM node:22-alpine
WORKDIR /nikao
COPY shared ./shared
COPY desktop/nikaod.js desktop/package.json ./desktop/
ENV NIKAO_DATA=/data
VOLUME /data
EXPOSE 53/udp
CMD ["node", "desktop/nikaod.js", "--router"]
