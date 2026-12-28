# Testing on a real device

Thank you for trying it. Reports from different devices help most.

## Before you start

- Use a **lab device** that you own or are allowed to test, that controls nothing, and that you can recover.
- Have a backup and another way in, such as a serial console.
- Stop if anything looks wrong.

Set up the tool with the [quick start](../README.md#quick-start). In the commands below, `dsg` stands for
`java -jar device-ssh-guard.jar --host ADDRESS`.

## Level 1: read-only

This is enough for a useful report. It saves nothing on the device.

- [ ] `dsg probe`
- [ ] `dsg exec -- "uname -a"`
- [ ] `dsg exec -- "df -h"`
- [ ] `dsg exec -- "cat /etc/os-release"`
- [ ] `dsg exec --timeout 2 -- "sleep 10"` says that the command was stopped
- [ ] `dsg exec -- "rm /tmp/x"` is refused

## Level 2: a small file in /tmp

- [ ] `dsg upload --local small.txt --remote /tmp/dsg-test.txt`
- [ ] `dsg download --remote /tmp/dsg-test.txt --local back.txt`, and both files are the same
- [ ] `dsg remove --remote /tmp/dsg-test.txt`

## Level 3: only if you can recover the device

- [ ] Upload a small file to your home folder, then remove it. This writes to flash
- [ ] Restart a service that does not matter
- [ ] Restart the device

## Report

Use the [device test report](https://github.com/batkulwarsanket-dotcom/device-ssh-guard/issues/new?template=device_test.yml).
"Everything worked" is useful too.

**Leave out** addresses, login names, host names, serial numbers, fingerprints and company names. `probe` prints
several of these, so do not paste its full output.
