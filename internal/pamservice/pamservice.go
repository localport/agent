// Package pamservice readies the Linux PAM service file localport sessions
// open, /etc/pam.d/localport, on hosts where no package installed it. The
// templates under templates/ are the files the deb, rpm and apk packages
// install (packaging/nfpm/localport.yaml), embedded unchanged.
package pamservice

// RecordName is the file in the device directory holding the SHA-256 of the
// service file localport last wrote (root:root 0600). localport updates the
// service file only while the record exists. Package scripts remove it to
// take the file over; service uninstall --purge removes it too.
const RecordName = "pam-localport.sha256"
