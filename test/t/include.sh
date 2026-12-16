# #include with wildcards, through conserver -S -S (syntax check, printing
# each console).

echo 'default * { master localhost; type exec; exec /bin/cat; }' >d.cf
con() { echo "console $1 { }"; }

mkdir conf.d empty.d
# not in name order, and the consoles need the default that 10- sets
con twenty >conf.d/20-b.cf
con nine >conf.d/9.cf
con upper >conf.d/Z.cf
cp d.cf conf.d/10-a.cf
con hidden >conf.d/.hidden.cf
con backup >'conf.d/20-b.cf~'

check() {
    echo "== $1"
    shift
    printf '%s\n' "$@" >c.cf
    syntax_check c.cf
}
check "* matches in name order, without dot files" '#include conf.d/*.cf'
check "? matches one character" '#include d.cf' '#include conf.d/?.cf'
check "[] matches a set" '#include d.cf' '#include conf.d/[2Z]*.cf'
check "wildcards in a directory name" '#include con*.d/*.cf'
check "parsing goes on after the #include" '#include conf.d/*.cf' 'console after { }'
check "no match isn't an error" '#include d.cf' '#include empty.d/*.cf' \
    '#include missing.d/*.cf' 'console c { }'
check "a missing file without wildcards still is" '#include d.cf' \
    '#include missing.cf' 'console c { }'

echo "== with -v, no match gives a message"
printf '%s\n' '#include d.cf' '#include empty.d/*.cf' 'console c { }' >c.cf
syntax_check c.cf -v | grep 'no files match'

# a file whose own name has wildcard characters
con exact >'x[1].cf'
con match >x1.cf
check "a file with exactly that name comes first" '#include d.cf' '#include x[1].cf'

mkdir bad.d
cp d.cf bad.d/1.cf
ln -s nowhere bad.d/2.cf
echo 'console bad { frobnicate yes; }' >bad.d/3.cf
con last >bad.d/4.cf
check "errors name the file, and the rest are read" '#include bad.d/*.cf' 'nonsense'

mkdir loop.d
echo '#include loop.d/*.cf' >loop.d/1.cf
check "a file that includes itself stops" '#include d.cf' '#include loop.d/*.cf' \
    'console c { }'
