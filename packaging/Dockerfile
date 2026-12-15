# Go builds on the host. BuildKit selects the matching Linux binary.
# DB-IP City Lite (CC BY 4.0), https://db-ip.com/db/download/ip-to-city-lite
# Pin the release so builds cannot silently switch geolocation data.
FROM --platform=$BUILDPLATFORM busybox:1.37 AS geoip
ADD --checksum=sha256:9d04994aff5295a26485012de9ef78510b62d2855f23b770f6934235afc12ae4 https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz /city.mmdb.gz
RUN gzip -dc /city.mmdb.gz > /city.mmdb && echo 'dc396b232a99182db699de768ac8348556b8c6a4c7c5b2bd50620c521560a9dd  /city.mmdb' | sha256sum -c -

FROM gcr.io/distroless/base-debian13
LABEL org.headscale.geoip="DB-IP City Lite 2026-12, https://db-ip.com/ (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/)"
COPY --from=geoip --chmod=0444 /city.mmdb /usr/share/headscale/city.mmdb
ARG TARGETARCH
COPY --chmod=0755 headscale-${TARGETARCH} /ko-app/headscale
ENV PATH="/ko-app:${PATH}"
ENTRYPOINT ["/ko-app/headscale"]
CMD ["serve"]
