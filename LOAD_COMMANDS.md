# eBPF Load Commands

## Build the container image (from repo root)

```bash
docker build -t hello-ebpf:localcl .
```

This build includes all three eBPF programs and all three Go loaders.

## Run a specific program

Pass the program name as the final argument:

### hello

```bash
docker run --rm -it --name hello-ebpf --privileged --network host --pid host -v /sys/kernel/debug:/sys/kernel/debug:rw -v /sys/fs/bpf:/sys/fs/bpf hello-ebpf:localcl hello
```

### bpf-filter

```bash
docker run --rm -it --name bpf-filter --privileged --network host --pid host -v /sys/kernel/debug:/sys/kernel/debug:rw -v /sys/fs/bpf:/sys/fs/bpf hello-ebpf:localcl bpf-filter
```

### streaming

```bash
docker run --rm -it --name streaming --privileged --network host --pid host -v /sys/kernel/debug:/sys/kernel/debug:rw -v /sys/fs/bpf:/sys/fs/bpf hello-ebpf:localcl streaming
```

## Valid program values

- `hello`
- `bpf-filter`
- `streaming`
