# Security policy

Security fixes are made for the latest release only.

Please [report a vulnerability privately](https://github.com/Omeynu/wirelend/security/advisories/new). Do not open a public
issue. Include the version, the steps to reproduce and the possible impact.

The most sensitive part is the elevated process: for cable sharing, Wirelend restarts itself with administrator rights to
run one action, then exits. Anything that lets another program or a device on the shared network influence that action is
in scope, as are pairing and requests between two PCs, the files Wirelend reads and its release process.
