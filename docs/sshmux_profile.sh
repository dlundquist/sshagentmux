

if [[ -n "${SSH_AUTH_SOCK}" ]]; then
    # redirect sshagentmux to file and source it so we can update this shell
    # invocations environment.
    OUTFILE=$(mktemp)
    /usr/local/bin/sshagentmux --socket /run/authorization_proxy.sock > $OUTFILE
    . $OUTFILE
    rm $OUTFILE
else
    export SSH_AUTH_SOCK=/run/authorization_proxy.sock
fi

