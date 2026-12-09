FROM alpine:3.20
RUN apk add --no-cache curl bash
COPY client_loop.sh /usr/local/bin/client_loop.sh
RUN chmod +x /usr/local/bin/client_loop.sh
ENTRYPOINT ["/usr/local/bin/client_loop.sh"]
