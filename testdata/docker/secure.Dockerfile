FROM alpine:3.20
RUN addgroup -S appgroup && adduser -S appuser -G appgroup
USER appuser
CMD ["echo", "NimbusFort secure container"]
