#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "katrng.h"
static int hexval(int c){ if(c>='0'&&c<='9')return c-'0'; if(c>='a'&&c<='f')return c-'a'+10; if(c>='A'&&c<='F')return c-'A'+10; return -1;}
static size_t unhex(const char*s, unsigned char*o){ size_t n=strlen(s)/2; for(size_t i=0;i<n;i++) o[i]=hexval(s[2*i])*16+hexval(s[2*i+1]); return n;}
static void phex(const unsigned char*b,size_t n){ for(size_t i=0;i<n;i++) printf("%02x",b[i]); }
static char line[1<<20], a[1<<19], b[1<<19];
int main(int argc,char**argv){
  if(argc>1 && !strcmp(argv[1],"verify")){
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES+64], sm[1<<18], m[1<<18];
    while(fgets(line,sizeof line,stdin)){
      if(sscanf(line,"%s %s",a,b)!=2) continue;
      size_t pkl=unhex(a,pk); size_t sml=unhex(b,sm); unsigned long long ml;
      int r = (pkl==CRYPTO_PUBLICKEYBYTES) ? crypto_sign_open(m,&ml,sm,sml,pk) : -1;
      printf("%d\n", r==0);
    }
    return 0;
  }
  if(argc>1 && !strcmp(argv[1],"gen")){ /* gen <seedbyte> : read msg hex per line, one keypair, output pk then sm per line */
    unsigned char ent[48]; for(int i=0;i<48;i++) ent[i]=(unsigned char)(atoi(argv[2])+i);
    randombytes_init(ent,NULL,256);
    static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES], m[1<<17], sm[(1<<17)+CRYPTO_BYTES];
    crypto_sign_keypair(pk,sk); phex(pk,sizeof pk); printf("\n");
    while(fgets(line,sizeof line,stdin)){
      line[strcspn(line,"\r\n")]=0; size_t ml=unhex(line,m); unsigned long long sml;
      if(crypto_sign(sm,&sml,m,ml,sk)) return 1; phex(sm,sml); printf("\n");
    }
    return 0;
  }
  return 2;
}
