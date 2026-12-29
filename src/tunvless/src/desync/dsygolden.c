#include "dsygolden.h"

#include <stdlib.h>
#include <string.h>

struct row {
    uint8_t family;
    const char *stage0;
    const char *stage1;
    const char *init;
};

static const struct row rows[DSY_BUILTIN_N] = {
    {1, "fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {1, "fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld,1220", NULL},
    {1, "fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {1, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {1, "fake:blob=fake_default_tls:tcp_ts=-1000:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {1, "fake:blob=fake_default_tls:tcp_ts=-1000:tcp_seq=1000000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {2, "multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", NULL},
    {2, "multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld,1220", NULL},
    {2, "multisplit:blob=fake_default_tls:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {2, "multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {2, "multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {2, "multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=open.spotify.com'),'experimental TLS SNI failed')"},
    {2, "multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {3, "fake:blob=fake_default_tls:tcp_ts=-1000:repeats=1", "multidisorder:pos=2,midsld:seqovl=1", NULL},
    {4, "hostfakesplit:host=google.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=google.com:tcp_md5:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=4pda.to:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=vk.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=vk.com:tcp_md5:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=w3.org:tcp_md5:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=icloud.com:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=yandex.ru:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=yandex.ru:tcp_md5:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=w3.org:tcp_ts=-1000:repeats=1", NULL, NULL},
    {4, "hostfakesplit:host=icloud.com:tcp_md5:repeats=1", NULL, NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=google.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=google.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=4pda.to:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=4pda.to:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=vk.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=vk.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=w3.org:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=w3.org:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=yandex.ru:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=www.microsoft.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=yandex.ru:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=icloud.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {5, "fake:blob=reasm_data:tls_mod=sni=www.microsoft.com:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {6, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {9, "hostfakesplit:host=9e1ca.test:tcp_ts=-1000:repeats=1", NULL, NULL},
    {10, "fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {6, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=dl.google.com'),'experimental TLS SNI failed')"},
    {9, "hostfakesplit:host=google.com:tcp_seq=1000000:repeats=1", NULL, NULL},
    {10, "fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", NULL},
    {6, "fake:blob=public_tls_pattern:tcp_ts=-1000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "multisplit:blob=public_tls_pattern:tcp_ts=-1000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {9, "hostfakesplit:host=9e1ca.test:tcp_seq=1000000:repeats=1", NULL, NULL},
    {10, "fake:blob=reasm_data:tls_mod=sni=google.com:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {6, "fake:blob=public_tls_pattern:tcp_seq=1000000:repeats=1", "multisplit:pos=1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {7, "multisplit:blob=public_tls_pattern:tcp_seq=1000000:pos=2:nodrop:repeats=1", "multisplit:pos=1,midsld", "public_tls_pattern=assert(tls_mod(fake_default_tls,'sni=max.ru'),'experimental TLS SNI failed')"},
    {9, "hostfakesplit:host=9e1ca.test:tcp_md5:repeats=1", NULL, NULL},
    {10, "fake:blob=reasm_data:tls_mod=sni=9e1ca.test:tcp_seq=1000000:repeats=1", "multisplit:pos=1,midsld", NULL},
    {11, "oob:urp=midsld", NULL, NULL},
    {12, "wssize:wsize=1:scale=1:warm", "multidisorder:pos=1,midsld", NULL},
    {13, "fake:blob=zero64:tcp_ts=-600000:tcp_ts_up", "multidisorder:pos=1,midsld", NULL},
    {14, "multidisorder:pos=1,midsld", NULL, NULL},
};

int dsy_golden(int number, struct dsy_profile *p) {
    const struct row *r;
    struct dsy_profile out;
    struct dsy_defs defs = {0};
    struct dsy_say quiet = {0};
    int rc;
    if (number < 1 || number > DSY_BUILTIN_N || !p) return -1;
    r = &rows[number - 1];
    memset(&out, 0, sizeof out);
    out.number = number;
    out.family = r->family;
    out.nstages = r->stage1 ? 2 : 1;
    rc = r->init ? dsy_define_lua(&defs, r->init, 0, &quiet) : 0;
    if (!rc) rc = dsy_parse_stage(&defs, DSY_TCP, r->stage0, &out.stage[0], &quiet);
    if (!rc && r->stage1) rc = dsy_parse_stage(&defs, DSY_TCP, r->stage1, &out.stage[1], &quiet);
    free(defs.v);
    if (rc) return -1;
    *p = out;
    return 0;
}
