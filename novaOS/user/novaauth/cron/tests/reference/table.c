/* SPDX-License-Identifier: MIT */
/* Verdict et entrées de cronie : table DOSSIER NOMBRE */
#define main crontab_main
#include "crontab.c"
#undef main
static unsigned long graine;
long random(void){graine=(graine*1103515245UL+12345UL)&0x7fffffffUL;return (long)graine;}
static void bits(bitstr_t*b,int n){unsigned long v=0;for(int i=0;i<n;i++)if(bit_test(b,i))v|=1UL<<i;printf("%lx ",v);}
static void brut(const char*s){for(;*s;s++)if((unsigned char)*s>32&&(unsigned char)*s<127&&*s!='\\')putchar(*s);else printf("\\%02x",(unsigned char)*s);}
static void voir(entry*e){if(!e)return;voir(e->next);
 printf("E ");bits(e->minute,60);bits(e->hour,24);bits(e->dom,31);bits(e->month,12);bits(e->dow,8);
 printf("%x %d ",e->flags,e->delay);brut(e->cmd);for(char**v=e->envp;*v;v++){putchar(' ');brut(*v);}putchar('\n');}
int main(int c,char**v){int n=atoi(v[2]);char f[4096];dup2(1,2);setvbuf(stdout,0,_IONBF,0);setvbuf(stderr,0,_IONBF,0);
 clearenv();setenv("X","y",1);ProgramName="crontab";strcpy(Filename,"t");
 struct passwd p={.pw_name="lea",.pw_passwd="x",.pw_uid=1000,.pw_gid=1000,.pw_gecos="",.pw_dir="/home/lea",.pw_shell="/bin/sh"};
 RandomScale=(double)1503238553/(double)(1lu<<31);
 for(int i=0;i<n;i++){p.pw_uid=i%4?1000:0;pw=&p;sprintf(f,"%s/%d",v[1],i);printf("== %d\n",i);
  FILE*x=fopen(f,"r");graine=0;int r=check_syntax(x);printf("V %d\n",r);fclose(x);
  graine=42;user*u=load_user(open(f,O_RDONLY),&p,"lea","lea","t");if(u)voir(u->crontab);else puts("ECHEC");}
 return 0;}
