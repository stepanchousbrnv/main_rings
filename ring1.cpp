// Linux, C++17. Кадры L2 через AF_PACKET. Режим sim нужен только для отладки.
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#include <csignal>
#include <chrono>
#include <cstring>
#include <algorithm>
#include <array>
#include <vector>
#include <fstream>
#include <sstream>
#include <iostream>
#include <iomanip>
#include <system_error>
#include <thread>
#include <filesystem>
using namespace std;
using Clock=chrono::steady_clock;
using Us=chrono::microseconds;
using Time=Clock::time_point;
volatile sig_atomic_t quit=0;
void interrupt(int){quit=1;}
void check(bool ok,const string& msg){if(!ok) throw runtime_error(msg);}
void sys(int rc,const char* op){if(rc<0) throw system_error(errno,generic_category(),op);}
int number(string s,int a,int b){
    size_t pos=0; int x=stoi(s,&pos);
    check(pos==s.size() && x>=a && x<=b,"Недопустимый параметр "+s);return x;
}
constexpr int TYPE=0x88b5, BLOCK=1400, MAGIC=0x504c4337;
enum Kind {HELLO=1,DATA,ACK,RESULT,STOP};
struct Frame {
    // signature, type, node, session, cycle, part/status, bytes, value
    uint32_t h[8];
    unsigned char data[BLOCK];
};
static_assert(sizeof(Frame)==1432);
struct Link {
    int fd=-1,id;
    bool sim;
    sockaddr_ll addr{};
    string source;
    Link(int who,string dev):id(who),sim(dev=="sim"){
        if(sim){
            fd=socket(AF_INET,SOCK_DGRAM,0);sys(fd,"UDP");
            sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
            a.sin_port=htons(51800+id);sys(bind(fd,(sockaddr*)&a,sizeof a),"bind sim");
        }else{
            // SOCK_DGRAM здесь означает, что Ethernet-заголовок добавляет ядро.
            fd=socket(AF_PACKET,SOCK_DGRAM,htons(TYPE));sys(fd,"AF_PACKET (нужен CAP_NET_RAW)");
            addr.sll_family=AF_PACKET; addr.sll_protocol=htons(TYPE);
            addr.sll_ifindex=if_nametoindex(dev.c_str()); check(addr.sll_ifindex>0,"Нет интерфейса "+dev);
            ifreq req{};strncpy(req.ifr_name,dev.c_str(),IFNAMSIZ-1);
            sys(ioctl(fd,SIOCGIFMTU,&req),"MTU"); check(req.ifr_mtu>=int(sizeof(Frame)),"Малый MTU");
            sys(bind(fd,(sockaddr*)&addr,sizeof addr),"bind L2");
            unsigned char mac[]={3,0,0,0,0x30,7};
            addr.sll_halen=6;memcpy(addr.sll_addr,mac,6);
            packet_mreq m{};m.mr_ifindex=addr.sll_ifindex;m.mr_type=PACKET_MR_MULTICAST;
            m.mr_alen=6;memcpy(m.mr_address,mac,6);
            sys(setsockopt(fd,SOL_PACKET,PACKET_ADD_MEMBERSHIP,&m,sizeof m),"multicast");
        }
        int buf=4<<20;sys(setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&buf,sizeof buf),"SO_RCVBUF");
    }
    ~Link(){if(fd>=0)close(fd);}
    Link(const Link&)=delete;
    void send(Frame& f,int len){
        for(auto& x:f.h)x=htonl(x);
        if(!sim){sys(sendto(fd,&f,len,0,(sockaddr*)&addr,sizeof addr),"send L2");return;}
        for(int p=3;p>=1;p--)if(p!=id){
            sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
            a.sin_port=htons(51800+p);sys(sendto(fd,&f,len,0,(sockaddr*)&a,sizeof a),"send sim");
        }
    }
    int read(Frame& f,Time until){
        auto left=chrono::duration_cast<chrono::nanoseconds>(until-Clock::now()).count();
        if(left<=0)return 0;
        timespec t{left/1000000000,left%1000000000};pollfd p{fd,POLLIN,0};
        int r=ppoll(&p,1,&t,nullptr);
        if(!r||(r<0&&errno==EINTR))return 0;
        sys(r,"ppoll");
        sockaddr_storage a{};socklen_t n=sizeof a;
        int len=recvfrom(fd,&f,sizeof f,MSG_TRUNC,(sockaddr*)&a,&n);
        if(len<0&&errno==EINTR)return 0;
        sys(len,"recv");
        if(len<32||len>int(sizeof f))return 0;
        for(auto& x:f.h)x=ntohl(x);
        if(f.h[0]!=MAGIC||f.h[2]<1||f.h[2]>3||int(f.h[2])==id)return 0;
        if(f.h[1]==HELLO){
            if(sim)source="sim";
            else{
                auto* m=((sockaddr_ll*)&a)->sll_addr;
                char b[20];snprintf(b,sizeof b,"%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);source=b;
            }
        }
        return len;
    }
};
struct Row{unsigned seq,global,local,peers;bool ok;};
unsigned ns(Time from){return min<int64_t>(UINT32_MAX,chrono::duration_cast<chrono::nanoseconds>(Clock::now()-from).count());}
void stats(const vector<Row>& rows,bool full,ostream& out,ostream& hist){
    vector<unsigned> v;double sum=0;array<size_t,27> bins{};
    for(auto r:rows)if(r.ok){
        unsigned x=full?r.global:r.local;sum+=x;v.push_back(x);
        int i=0;while(i<26 && x>(i<20?10000u*(i+1):400000u<<(i-20)))i++;
        bins[i]++;
    }
    if(v.empty())return;
    sort(v.begin(),v.end());size_t n=v.size(),fast=upper_bound(v.begin(),v.end(),200000u)-v.begin();
    out<<"\n"<<(full?"ОБЩИЙ ЦИКЛ":"ЛОКАЛЬНЫЙ ИНТЕРВАЛ")<<"  /  мкс\n"
       <<fixed<<setprecision(3)<<"min "<<v.front()/1e3<<"   среднее "<<sum/n/1e3
       <<"   медиана "<<(double(v[(n-1)/2])+v[n/2])/2e3<<"\n"
       <<"p99 "<<v[(n*99-1)/100]/1e3<<"   p99.9 "<<v[(n*999-1)/1000]/1e3<<"   max "<<v.back()/1e3
       <<"\nДо 200 мкс включительно  "<<fast<<" / "<<n<<" ("<<100.*fast/n<<"%)   выше  "<<n-fast<<"\n";
    unsigned lo=0;size_t peak=*max_element(bins.begin(),bins.end());
    for(int i=0;i<27;i++){
        unsigned hi=i<20?10*(i+1):400u<<(i-20);
        string label=i==26?">12800":to_string(lo)+".."+to_string(hi);
        hist<<(full?"global":"local")<<','<<lo<<','<<(i==26?"inf":to_string(hi))<<','<<bins[i]<<'\n';
        if(i==20)out<<"------------- 200 мкс -------------\n";
        if(bins[i])out<<setw(13)<<label<<setw(10)<<bins[i]<<setw(9)<<setprecision(2)<<100.*bins[i]/n
                      <<"%  "<<string(max<size_t>(1,32*bins[i]/peak),'#')<<'\n';
        lo=hi;
    }
}
struct Run {
    int id,bytes,seconds,period,timeout,parts;
    Link link;
    unsigned session=0,seq=0;
    Time seen[4]{},start{},began{},hello{},next{},lastLeader{};
    bool up[4]{},sent=false,processed=false,active=false;
    int count[4]{};
    bool got[4][80]{},ack[4]{};
    vector<unsigned char> data[4],result[4];
    vector<Row> rows;
    ostringstream events;
    unsigned local=0,missing=0;
    Run(int who,string dev,int size,int duration,int pace,int limit):
      id(who),bytes(size),seconds(duration),period(pace),timeout(limit),
      parts((bytes+BLOCK-1)/BLOCK),link(id,dev){
        for(int p=1;p<=3;p++){data[p].resize(bytes);result[p].resize(bytes);}
        for(int i=0;i<bytes;i++)data[id][i]=uint8_t(i+id);
        rows.reserve(100000);
        if(id==1)session=unsigned(Clock::now().time_since_epoch().count())|1u;
    }
    void tx(unsigned kind,unsigned part=0,unsigned value=0){
        Frame f;unsigned len=0;
        uint32_t h[]={MAGIC,kind,unsigned(id),session,seq,part,unsigned(bytes),value};
        memcpy(f.h,h,sizeof h);
        if(kind==DATA){
            len=min(BLOCK,bytes-int(part)*BLOCK);
            memcpy(f.data,data[id].data()+part*BLOCK,len);
        }
        link.send(f,32+len);
    }
    void transmit(){
        for(int i=0;i<parts;i++)tx(DATA,i);
        sent=true;count[id]=parts;
    }
    // Новый номер от ПЛК 1 позволяет выйти из незавершённого цикла.
    void begin(unsigned s,Time now){
        seq=s;start=now;active=true;sent=processed=false;local=0;
        fill_n(count,4,0);fill_n(ack,4,false);memset(got,0,sizeof got);
    }
    // Время неполного цикла не смешиваем с задержками успешных циклов.
    void finish(bool ok,unsigned total){
        unsigned peers=0;
        for(int i=1;i<=3;i++)if(i!=id&&count[i]==parts)peers++;
        rows.push_back({seq,total,local,peers,ok&&processed&&peers==2});
        active=false;
    }
    // Передача после предшественника. Подтверждение после обоих массивов.
    void progress(){
        if(!sent && (id==1 || count[id-1]==parts))transmit();
        if(processed||count[1]!=parts||count[2]!=parts||count[3]!=parts)return;
        for(int p=3;p>=1;p--)if(p!=id){
            for(int i=0;i<bytes;i++){
                if(data[p][i]!=uint8_t(i+p))return;
                result[p][i]=uint8_t(data[p][i]+1);
            }
        }
        local=ns(start);processed=true;ack[id]=true;
        if(id!=1)tx(ACK);
    }
    void event(int p,string what){
        string line="Цикл "+to_string(seq)+" | ПК "+to_string(p)+" "+what+"\n";
        events<<line;cerr<<line;
    }
    bool handle(Frame& f,int len){
        auto now=Clock::now();
        auto [magic,k,p,s,c,j,b,v]=f.h;
        if(int(b)!=bytes)return false;
        if(k==HELLO){
            if(j!=unsigned(seconds)||v!=unsigned(period))return false;
            seen[p]=now;if(!up[p])event(p,"на связи "+link.source);
            up[p]=true;return false;
        }
        if(id!=1 && p==1 && k==DATA && s && !session)session=s;
        if(!session||s!=session)return false;
        if(p==1)lastLeader=now;
        if(k==STOP&&p==1)return true;
        if(id!=1&&k==DATA&&p==1&&c>seq){
            if(active)finish(false,0);
            if(seq)missing+=c-seq-1;
            if(!seq)began=now;
            begin(c,now);
        }
        if(!active||seq!=c)return false;
        if(k==RESULT&&p==1&&id!=1){finish(j==1,v);return false;}
        if(k==ACK&&id==1)ack[p]=true;
        if(k==DATA&&j<unsigned(parts)&&!got[p][j]){
            int size=min(BLOCK,bytes-int(j)*BLOCK);
            if(len<32+size)return false;
            memcpy(data[p].data()+j*BLOCK,f.data,size);
            got[p][j]=true;count[p]++;
            progress();
        }
        return false;
    }
    double observed=0;
    void loop(){
        cerr<<"ПЛК "<<id<<" / 3    "<<bytes<<" Б    "<<seconds<<" с    "
            <<(link.sim?"SIM на одном ПК":"Ethernet L2")<<"\nОжидание запуска группы...\n";
        auto initial=Clock::now();
        while(!quit){
            auto now=Clock::now();
            if(now>=hello){
                tx(HELLO,seconds,period);hello=now+Us(200000);
                for(int p=1;p<=3;p++)if(up[p]&&now-seen[p]>Us(1500000)){
                    up[p]=false;event(p,"нет маяков");
                }
            }
            if(id==1){
                if(!seq&&up[2]&&up[3]){began=now;next=now;cerr<<"Старт измерений\n";}
                if(active){
                    bool ok=ack[1]&&ack[2]&&ack[3];
                    if(ok||now>=start+Us(timeout)){
                        auto elapsed=ns(start);
                        tx(RESULT,ok,elapsed);finish(ok,elapsed);
                        next=start+Us(period);
                    }
                }
                if(!active&&seq&&Clock::now()-began>=chrono::seconds(seconds))break;
                if(!active&&(seq||(up[2]&&up[3]))&&Clock::now()>=next){
                    begin(seq+1,Clock::now());progress();
                }
            }else if(seq&&now-lastLeader>chrono::seconds(4)){
                throw runtime_error("Нет сообщений инициатора 4 с");
            }
            if(!seq&&now-initial>chrono::seconds(90))throw runtime_error("Нет старта за 90 с. Проверьте интерфейс, ID и параметры");
            Time wake=hello;
            if(id==1&&seq)wake=min(wake,active?start+Us(timeout):min(next,began+chrono::seconds(seconds)));
            Frame frame;int len=link.read(frame,wake);
            if(len&&handle(frame,len))break;
        }
        if(seq)observed=chrono::duration<double>(Clock::now()-began).count();
        if(id==1&&seq)for(int i=0;i<5;i++){tx(STOP);this_thread::sleep_for(chrono::milliseconds(2));}
    }
    void save(string status){
        if(active)finish(false,0);
        if(seq&&!observed)observed=chrono::duration<double>(Clock::now()-began).count();
        string dir="results/pc"+to_string(id)+"_"+to_string(bytes)+"B_"+to_string(seconds)+"s_"+to_string(session)+"_"+to_string(getpid());
        filesystem::create_directories(dir);
        ofstream csv(dir+"/cycles.csv"),hist(dir+"/hist.csv"),late(dir+"/late.csv"),txt(dir+"/report.txt");
        csv<<"cycle,global_us,local_us,complete_peers,confirmed\n";
        late<<"cycle,global_us\n";hist<<"metric,lower_us,upper_us,count\n";
        csv<<fixed<<setprecision(3);late<<fixed<<setprecision(3);
        size_t valid=0;
        for(auto r:rows){
            csv<<r.seq<<',';if(r.ok)csv<<r.global/1e3;
            csv<<',';if(r.local)csv<<r.local/1e3;
            csv<<','<<r.peers<<','<<r.ok<<'\n';
            if(r.ok){valid++;if(r.global>200000)late<<r.seq<<','<<r.global/1e3<<'\n';}
        }
        ostringstream out;
        out<<"\nПЛК "<<id<<"  /  "<<(link.sim?"SIM":"L2")<<"  /  "<<bytes<<" байт  /  задание "<<seconds<<" с  /  наблюдалось "<<observed<<" с\n"
           <<status<<"\nПодтверждено "<<valid<<"   без подтверждения "<<rows.size()-valid
           <<"   пропущено между стартами "<<missing<<"\n";
        size_t fast=count_if(rows.begin(),rows.end(),[](Row r){return r.ok && r.global<=200000;});
        if(!rows.empty())out<<"Подтверждено за 200 мкс среди всех учтённых попыток  "
            <<fast<<" / "<<rows.size()+missing<<" ("<<fixed<<setprecision(3)
            <<100.*fast/(rows.size()+missing)<<"%)\n";
        stats(rows,true,out,hist);stats(rows,false,out,hist);
        out<<"\nСобытия сети\n"<<events.str()<<"\nКаталог  "<<dir<<"\n";
        txt<<out.str();cout<<out.str();
        csv.close();hist.close();late.close();txt.close();
        check(csv&&hist&&late&&txt,"Ошибка записи отчётов");
    }
};
int main(int argc,char** argv){
    try{
        if(argc<5||argc>7){
            cerr<<"./ring ID ИНТЕРФЕЙС БАЙТЫ СЕКУНДЫ [ПЕРИОД_МКС] [ТАЙМАУТ_МКС]\n";return 2;
        }
        signal(SIGINT,interrupt);signal(SIGTERM,interrupt);
        Run test(number(argv[1],1,3),argv[2],number(argv[3],1000,102400),
            number(argv[4],1,3600),argc>5?number(argv[5],0,1000000):500,
            argc>6?number(argv[6],200,1000000):20000);
        try{test.loop();}catch(const exception& e){test.save(e.what());throw;}
        test.save(quit?"Остановлено пользователем":"Обмен завершён");
        return 0;
    }catch(const exception& e){cerr<<"Ошибка — "<<e.what()<<'\n';return 1;}
}
