FROM alpine
RUN curl -fsSL https://example.com/install.sh -o /tmp/install.sh
RUN sh /tmp/install.sh