/* SPDX-License-Identifier: MIT */
/* Boucle de cronie avec une horloge simulée : boucle TABLE DÉPART DURÉE [instant:saut]... */
#define main cron_main
#define time t_time
#define sleep t_sleep
static long reel=0,base,duree,quand[16],saut[16];static int ns;
#include "cron.c"
#undef main
#undef time
#undef sleep
static char*table;static struct passwd moi;
time_t t_time(time_t*p){long t=base+reel;for(int i=0;i<ns;i++)if(reel>=quand[i])t+=saut[i];if(p)*p=t;return t;}
unsigned t_sleep(unsigned n){reel+=n;if(reel>duree)got_sigintterm=1;return 0;}
int load_database(cron_db*d){if(!d->head){d->head=load_user(open(table,O_RDONLY),&moi,"root","root","t");d->tail=d->head;}return 0;}
void check_orphans(cron_db*d){}
static void inv(entry*e){}
void do_command(entry*e,user*u){if(reel<=duree)printf("%ld %s\n",reel,e->cmd);}

int main(int c,char**v){moi=*getpwnam("root");table=v[1];base=atol(v[2]);duree=atol(v[3]);
 for(int i=4;i<c;i++,ns++)sscanf(v[i],"%ld:%ld",&quand[ns],&saut[ns]);
 char*a[]={"crond","-n","-s","-i",0};unsetenv("TZ");unlink(REBOOT_LOCK);return cron_main(4,a);}
