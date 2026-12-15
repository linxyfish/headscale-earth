# Go builds on the host. BuildKit selects the matching Linux binary.
FROM gcr.io/distroless/base-debian13
ARG TARGETARCH
COPY --chmod=0755 headscale-${TARGETARCH} /ko-app/headscale
ENV PATH="/ko-app:${PATH}"
ENTRYPOINT ["/ko-app/headscale"]
CMD ["serve"]
