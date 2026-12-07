# Config file parsing, through conserver -S -S (syntax check, printing
# each console).

echo 'console inc1 { master localhost; type exec; exec /bin/cat; }' >inc1.cf
echo 'console inc2 { master localhost; type exec; exec /bin/cat; }' >inc2.cf

echo "== aliases: commas between them, none before the first"
cat >c.cf <<'C'
default * { master localhost; type exec; exec /bin/cat; }
console c1 { aliases a1,a2,a3; }
console c2 { aliases solo; }
console c3 { }
C
syntax_check c.cf

echo "== comments that look like #include"
for t in includes partial empty real; do
    case $t in
	includes) printf '#includes are cool\n#include inc1.cf\n' ;;
	partial) printf '#incl\n#include inc1.cf\n' ;;
	empty) printf '#include\n#include inc1.cf\n' ;;
	real) printf '# comment\n#include inc1.cf\n  #include inc2.cf\n' ;;
    esac >i.cf
    echo "-- $t"
    syntax_check i.cf
done

echo "== #include in the middle of an unfinished value"
cat >v.cf <<'C'
default * { type exec; exec /bin/cat; master localhost; }
console v1 { rw alice; ro * #include inc1.cf
}
C
syntax_check v.cf

echo "== timestamp: a number with no unit is minutes, even before a, b or t"
cat >t.cf <<'C'
default * { type exec; exec /bin/cat; master localhost; }
console five_a { timestamp 5a; }
console five_m_a { timestamp 5ma; }
console bad { timestamp 5x; }
C
syntax_check t.cf

echo "== errors name the file and line"
cat >e.cf <<'C'
default * { type exec; exec /bin/cat; master localhost; }
console ok { }
console nokey { frobnicate yes; }
console unterminated { rw alice
C
syntax_check e.cf
