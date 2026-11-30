// The plugin dlbench.c dlopens: two exported symbols, nothing else. The N_DLOPEN
// copies (libbenchplug0.so .. libbenchplug7.so, made by bench.sh) each exercise
// the full load path once.
int plug_answer(void) {
    return 42;
}

const char *plug_name = "benchplug";
