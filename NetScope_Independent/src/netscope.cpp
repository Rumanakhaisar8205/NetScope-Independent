// NetScope Independent: offline, bounded classic-PCAP packet analysis.
// Original implementation; protocol parsing based on wire formats, not upstream source.
#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
namespace fs = std::filesystem;
using Byte = std::uint8_t;
using Bytes = std::vector<Byte>;
constexpr std::size_t MAX_CAPTURE = 128ull * 1024 * 1024;
constexpr std::size_t MAX_PACKETS = 1000000;
static std::uint16_t be16(const Byte* p){return (std::uint16_t(p[0])<<8)|p[1];}
static std::uint32_t le32(const Byte* p){return std::uint32_t(p[0])|(std::uint32_t(p[1])<<8)|(std::uint32_t(p[2])<<16)|(std::uint32_t(p[3])<<24);}
static std::uint16_t le16(const Byte* p){return p[0]|(std::uint16_t(p[1])<<8);}
static std::string lower(std::string s){for(char& c:s)if(c>='A'&&c<='Z')c=char(c+32);return s;}
static bool domain_valid(const std::string& s){
    if(s.empty()||s.size()>253)return false;
    std::size_t start=0;
    for(std::size_t i=0;i<=s.size();++i){
        if(i<s.size()&&s[i]!='.'){
            char c=s[i];
            if(!(c>='a'&&c<='z')&&!(c>='0'&&c<='9')&&c!='-')return false;
        }else{
            if(i==start||i-start>63||s[start]=='-'||s[i-1]=='-')return false;
            start=i+1;
        }
    }
    return true;
}
static std::string hostname(std::string s){
    s=lower(std::move(s));if(!s.empty()&&s.back()=='.')s.pop_back();
    return domain_valid(s)?s:std::string{};
}
static bool matches(const std::string& name,const std::string& suffix){
    return name==suffix||(name.size()>suffix.size()&&name.compare(name.size()-suffix.size(),suffix.size(),suffix)==0&&name[name.size()-suffix.size()-1]=='.');
}
static std::string ip_string(const Byte* p){
    return std::to_string(p[0])+"."+std::to_string(p[1])+"."+std::to_string(p[2])+"."+std::to_string(p[3]);
}
struct Packet {
    std::array<Byte,16> record{};
    Bytes frame;
    std::uint8_t proto=0;
    std::uint16_t source_port=0,destination_port=0;
    std::size_t payload_at=0,payload_len=0;
    std::uint64_t flow_hash=0;
};
struct Capture {std::array<Byte,24> header{};std::vector<Packet> packets;std::uint64_t bytes=0;};
static bool read_exact(std::istream& in,Byte* p,std::size_t n){return bool(in.read(reinterpret_cast<char*>(p),std::streamsize(n)));}
static void parse_packet(Packet& p){
    auto& b=p.frame;
    if(b.size()<34||be16(&b[12])!=0x0800||(b[14]>>4)!=4)throw std::runtime_error("Only untagged Ethernet IPv4 is supported");
    std::size_t ihl=(b[14]&15)*4, total=be16(&b[16]);
    if(ihl<20||total<ihl||14+total>b.size()||(be16(&b[20])&0x3fff))throw std::runtime_error("Malformed or fragmented IPv4");
    p.proto=b[23];
    std::size_t start=14+ihl, remaining=total-ihl, h=0;
    if(p.proto==6){
        if(remaining<20)throw std::runtime_error("Truncated TCP");
        h=(b[start+12]>>4)*4;
        if(h<20||h>remaining)throw std::runtime_error("Invalid TCP header");
    }else if(p.proto==17){
        if(remaining<8)throw std::runtime_error("Truncated UDP");
        auto length=be16(&b[start+4]);
        if(length<8||length>remaining)throw std::runtime_error("Invalid UDP length");
        remaining=length;h=8;
    }else throw std::runtime_error("Only TCP/UDP are supported");
    p.source_port=be16(&b[start]);p.destination_port=be16(&b[start+2]);
    p.payload_at=start+h;p.payload_len=remaining-h;
    // Stable hash of the directional five-tuple: both IPs, both ports, protocol.
    std::uint64_t hash=14695981039346656037ull;
    auto mix=[&](Byte x){hash=(hash^x)*1099511628211ull;};
    for(std::size_t i=26;i<34;++i)mix(b[i]);
    for(std::size_t i=start;i<start+4;++i)mix(b[i]);
    mix(p.proto);
    // Final mixing prevents simple port patterns from selecting only a subset of shards.
    hash^=hash>>33;hash*=0xff51afd7ed558ccdull;hash^=hash>>33;hash*=0xc4ceb9fe1a85ec53ull;hash^=hash>>33;
    p.flow_hash=hash;
}
static Capture load(const fs::path& path){
    auto size=fs::file_size(path);
    if(size<24||size>MAX_CAPTURE)throw std::runtime_error("Capture size outside 24 bytes–128 MiB");
    std::ifstream in(path,std::ios::binary);Capture c;
    if(!read_exact(in,c.header.data(),24)||le32(c.header.data())!=0xa1b2c3d4||le16(c.header.data()+4)!=2||le16(c.header.data()+6)!=4||le32(c.header.data()+20)!=1)
        throw std::runtime_error("Use little-endian microsecond Ethernet PCAP 2.4");
    auto snap=le32(c.header.data()+16);
    if(!snap||snap>262144)throw std::runtime_error("Invalid snaplen");
    std::uint64_t consumed=24;
    while(consumed<size){
        if(size-consumed<16||c.packets.size()>=MAX_PACKETS)throw std::runtime_error("Incomplete record or packet limit exceeded");
        Packet p;if(!read_exact(in,p.record.data(),16))throw std::runtime_error("Cannot read packet header");
        auto captured=le32(p.record.data()+8),original=le32(p.record.data()+12);
        if(le32(p.record.data()+4)>=1000000||captured<34||captured>65549||captured>snap||captured>original||captured>size-consumed-16)
            throw std::runtime_error("Invalid packet record");
        p.frame.resize(captured);
        if(!read_exact(in,p.frame.data(),captured))throw std::runtime_error("Incomplete packet data");
        parse_packet(p);c.bytes+=captured;consumed+=16+captured;c.packets.push_back(std::move(p));
    }
    return c;
}
// TLS ClientHello only, when the complete handshake is present in one TCP payload.
static std::string tls_sni(const Byte* p,std::size_t n){
    if(n<9||p[0]!=22||p[1]!=3)return {};
    std::size_t record_end=5+be16(p+3);
    if(record_end>n||record_end<9||p[5]!=1)return {};
    std::size_t hello_end=9+(std::size_t(p[6])<<16)+(std::size_t(p[7])<<8)+p[8];
    if(hello_end>record_end||hello_end<44)return {};
    std::size_t i=9+2+32;
    auto skip=[&](std::size_t count){if(count>hello_end-i)return false;i+=count;return true;};
    if(i>=hello_end)return {};
    auto session=p[i++];if(!skip(session)||hello_end-i<2)return {};
    auto ciphers=be16(p+i);i+=2;if(ciphers<2||ciphers%2||!skip(ciphers)||i>=hello_end)return {};
    auto compression=p[i++];if(!skip(compression)||hello_end-i<2)return {};
    std::size_t ext=be16(p+i);i+=2;if(ext>hello_end-i)return {};
    auto end=i+ext;
    while(end-i>=4){
        auto type=be16(p+i),len=be16(p+i+2);i+=4;if(len>end-i)return {};
        if(type==0){
            if(len<2)return {};
            std::size_t j=i+2,list=be16(p+i);
            if(list!=std::size_t(len)-2)return {};
            std::size_t stop=j+list;
            while(stop-j>=3){
                auto kind=p[j];auto count=be16(p+j+1);j+=3;
                if(count>stop-j)return {};
                if(kind==0)return hostname(std::string(reinterpret_cast<const char*>(p+j),count));
                j+=count;
            }
            return {};
        }
        i+=len;
    }
    return {};
}
static std::string http_host(const Byte* p,std::size_t n){
    if(!n)return {};
    std::string data(reinterpret_cast<const char*>(p),std::min(n,std::size_t(16384)));
    static const std::array<std::string,8> methods={"GET ","POST ","HEAD ","PUT ","DELETE ","OPTIONS ","PATCH ","CONNECT "};
    bool request=false;for(auto& m:methods)if(data.rfind(m,0)==0)request=true;
    if(!request)return {};
    auto first=data.find("\r\n");if(first==std::string::npos)return {};
    std::size_t i=first+2;
    while(i<data.size()){
        auto j=data.find("\r\n",i);if(j==std::string::npos||j==i)break;
        auto line=data.substr(i,j-i);
        if(line.size()>=5&&lower(line.substr(0,5))=="host:"){
            auto host=line.substr(5);auto a=host.find_first_not_of(" \t");if(a==std::string::npos)return {};
            host=host.substr(a);host.erase(host.find_last_not_of(" \t")+1);
            auto colon=host.find(':');if(colon!=std::string::npos)host.resize(colon);
            return hostname(host);
        }
        i=j+2;
    }
    return {};
}
static std::string dns_question(const Byte* p,std::size_t n){
    if(n<12||!be16(p+4))return {};
    std::size_t i=12;std::string domain;
    while(i<n){
        auto len=p[i++];
        if(!len)return n-i>=4?hostname(domain):std::string{};
        // Some DNS messages use compressed names; this demo intentionally ignores those.
        if(len>63||len>n-i||domain.size()+len+1>254)return {};
        if(!domain.empty())domain+='.';
        domain.append(reinterpret_cast<const char*>(p+i),len);i+=len;
    }
    return {};
}
static std::string app_for(const std::string& h){
    static const std::vector<std::pair<std::string,std::vector<std::string>>> rules={
        {"YouTube",{"youtube.com","youtu.be","ytimg.com"}},{"Google",{"google.com","googleapis.com","gstatic.com"}},
        {"Facebook",{"facebook.com","fbcdn.net"}},{"Instagram",{"instagram.com","cdninstagram.com"}},
        {"Twitter/X",{"twitter.com","x.com","twimg.com","t.co"}},{"Netflix",{"netflix.com","nflxvideo.net"}},
        {"Amazon",{"amazon.com","amazonaws.com"}},{"Microsoft",{"microsoft.com","office.com","live.com"}},
        {"Apple",{"apple.com","icloud.com"}},{"WhatsApp",{"whatsapp.com","whatsapp.net"}},
        {"Telegram",{"telegram.org","t.me"}},{"TikTok",{"tiktok.com","tiktokcdn.com"}},
        {"Spotify",{"spotify.com","scdn.co"}},{"Zoom",{"zoom.us"}},{"Discord",{"discord.com","discord.gg"}},
        {"GitHub",{"github.com","githubusercontent.com"}},{"Cloudflare",{"cloudflare.com","cloudflare-dns.com"}}
    };
    for(auto& rule:rules)for(auto& suffix:rule.second)if(matches(h,suffix))return rule.first;
    return {};
}
struct Classification{std::string app,domain;};
static Classification classify(const Packet& packet){
    const Byte* p=packet.frame.data()+packet.payload_at;std::size_t n=packet.payload_len;
    auto port=[&](int x){return packet.source_port==x||packet.destination_port==x;};
    if(port(53)){
        if(packet.proto==17)return {"DNS",dns_question(p,n)};
        if(n>=2&&be16(p)<=n-2)return {"DNS",dns_question(p+2,be16(p))};
        return {"DNS",{}};
    }
    if(packet.proto==6){
        auto h=tls_sni(p,n);
        if(!h.empty()){auto app=app_for(h);return {app.empty()?(port(443)?"HTTPS":"TLS"):app,h};}
        h=http_host(p,n);
        if(!h.empty()){auto app=app_for(h);return {app.empty()?"HTTP":app,h};}
        if(port(443))return {"HTTPS",{}}; // heuristic, not decryption
        if(port(80))return {"HTTP",{}};
        if(n>=5&&p[0]==22&&p[1]==3)return {"TLS",{}};
    }
    if(packet.proto==17&&port(443)&&n>=6&&(p[0]&0xc0)==0xc0)return {"QUIC",{}};
    return {"Unknown",{}};
}
struct Options{
    fs::path input,output,json;
    int lbs=2,fps=2;
    std::set<std::string> apps,ips,domains;
};
static const std::set<std::string> APP_NAMES={"YouTube","Google","Facebook","Instagram","Twitter/X","Netflix","Amazon","Microsoft","Apple","WhatsApp","Telegram","TikTok","Spotify","Zoom","Discord","GitHub","Cloudflare","HTTP","HTTPS","DNS","Unknown","TLS","QUIC"};
static bool ipv4_valid(const std::string& s){
    int parts=0;std::size_t start=0;
    for(std::size_t i=0;i<=s.size();++i)if(i==s.size()||s[i]=='.'){
        if(i==start||i-start>3||(i-start>1&&s[start]=='0'))return false;
        int value=0;
        for(auto j=start;j<i;++j){if(s[j]<'0'||s[j]>'9')return false;value=value*10+s[j]-'0';}
        if(value>255)return false;
        ++parts;start=i+1;
    }
    return parts==4;
}
static int number(const std::string& s,int max){
    if(s.size()!=1||s[0]<'1'||s[0]>'0'+max)throw std::runtime_error("Invalid worker configuration");
    return s[0]-'0';
}
static Options options(int argc,char** argv){
    if(argc<3)throw std::runtime_error("Usage: dpi_engine input.pcap output.pcap --json report.json [--lbs 1|2 --fps 1..4 --block-app NAME --block-ip IP --block-domain DOMAIN]");
    Options o;o.input=argv[1];o.output=argv[2];
    for(int i=3;i<argc;++i){
        std::string flag=argv[i];if(i+1==argc)throw std::runtime_error("Missing value: "+flag);
        std::string v=argv[++i];
        if(flag=="--json")o.json=v;
        else if(flag=="--lbs")o.lbs=number(v,2);
        else if(flag=="--fps")o.fps=number(v,4);
        else if(flag=="--block-app"){if(!APP_NAMES.count(v))throw std::runtime_error("Unknown app: "+v);o.apps.insert(v);}
        else if(flag=="--block-ip"){if(!ipv4_valid(v))throw std::runtime_error("Invalid IPv4 rule");o.ips.insert(v);}
        else if(flag=="--block-domain"){auto h=hostname(v);if(h.empty())throw std::runtime_error("Invalid domain rule");o.domains.insert(h);}
        else throw std::runtime_error("Unknown option: "+flag);
    }
    if(o.json.empty())throw std::runtime_error("--json is required");
    auto in=fs::weakly_canonical(o.input),out=fs::weakly_canonical(o.output),json=fs::weakly_canonical(o.json);
    if(in==out||in==json||out==json)throw std::runtime_error("Input, output and report must be distinct paths");
    return o;
}
template<typename T>class Queue{
    std::mutex lock;std::condition_variable ready,space;std::deque<T> items;bool closed=false;
public:
    void push(T x){std::unique_lock<std::mutex> l(lock);space.wait(l,[&]{return items.size()<2048;});items.push_back(x);ready.notify_one();}
    bool pop(T& x){std::unique_lock<std::mutex> l(lock);ready.wait(l,[&]{return closed||!items.empty();});if(items.empty())return false;x=items.front();items.pop_front();space.notify_one();return true;}
    void close(){std::lock_guard<std::mutex> l(lock);closed=true;ready.notify_all();}
};
struct WorkerStats{
    std::uint64_t count=0,tcp=0,udp=0,dropped=0;
    std::map<std::string,std::uint64_t> apps;
    std::map<std::string,std::string> domains;
};
static void write_bytes(std::ostream& out,const Byte* data,std::size_t size){out.write(reinterpret_cast<const char*>(data),std::streamsize(size));if(!out)throw std::runtime_error("Output write failed");}
static std::string quoted(const std::string& s){
    std::string out="\"";
    for(char c:s){if(c=='"'||c=='\\')out+='\\';out+=c;}
    return out+"\"";
}
template<typename T>static void array_json(std::ostream& out,const std::vector<T>& v){out<<"[";for(std::size_t i=0;i<v.size();++i){if(i)out<<",";out<<v[i];}out<<"]";}
static int run(const Options& o){
    auto begin=std::chrono::steady_clock::now();
    auto capture=load(o.input);
    const int workers=o.lbs*o.fps;
    // Reader loads packet bytes once; each record index belongs to one worker.
    // Dedicated LB and processing threads communicate through bounded queues.
    std::vector<Queue<std::size_t>> lbq(o.lbs),fpq(workers);
    std::vector<WorkerStats> metrics(workers);
    std::vector<std::uint64_t> lb_counts(o.lbs);
    std::vector<Byte> keep(capture.packets.size(),1);
    std::vector<std::thread> fp,lb;
    // Thread creation failure is fatal, but prevent joinable-thread termination.
    try{
        for(int w=0;w<workers;++w)fp.emplace_back([&,w]{
            auto& m=metrics[w];std::size_t index;
            while(fpq[w].pop(index)){
                const auto& p=capture.packets[index];
                auto c=classify(p);
                bool drop=o.apps.count(c.app)||o.ips.count(ip_string(p.frame.data()+26));
                if(!c.domain.empty()){
                    m.domains.emplace(c.domain,c.app);
                    for(auto& d:o.domains)if(matches(c.domain,d))drop=true;
                }
                keep[index]=drop?0:1;
                ++m.count;++m.apps[c.app];if(p.proto==6)++m.tcp;else ++m.udp;if(drop)++m.dropped;
            }
        });
        for(int b=0;b<o.lbs;++b)lb.emplace_back([&,b]{
            std::size_t index;
            while(lbq[b].pop(index)){
                const auto hash=capture.packets[index].flow_hash;
                auto w=b*o.fps+int((hash/o.lbs)%o.fps);
                fpq[w].push(index);++lb_counts[b];
            }
        });
    }catch(...){
        for(auto& q:lbq)q.close();
        for(auto& t:lb)t.join();
        for(auto& q:fpq)q.close();
        for(auto& t:fp)t.join();
        throw;
    }
    for(std::size_t i=0;i<capture.packets.size();++i)lbq[capture.packets[i].flow_hash%o.lbs].push(i);
    for(auto& q:lbq)q.close();
        for(auto& t:lb)t.join();
    for(auto& q:fpq)q.close();
        for(auto& t:fp)t.join();
    // Merge counters only after joining, then serialize in input order.
    std::map<std::string,std::uint64_t> apps;
    std::map<std::string,std::string> domains;
    std::uint64_t tcp=0,udp=0,drop=0;std::vector<std::uint64_t> fp_counts;
    for(auto& m:metrics){
        tcp+=m.tcp;udp+=m.udp;drop+=m.dropped;fp_counts.push_back(m.count);
        for(auto& x:m.apps)apps[x.first]+=x.second;
        for(auto& x:m.domains)domains.emplace(x);
    }
    std::ofstream result(o.output,std::ios::binary|std::ios::trunc);
    if(!result)throw std::runtime_error("Cannot create output PCAP");
    write_bytes(result,capture.header.data(),24);
    for(std::size_t i=0;i<capture.packets.size();++i)if(keep[i]){
        const auto& p=capture.packets[i];write_bytes(result,p.record.data(),16);write_bytes(result,p.frame.data(),p.frame.size());
    }
    result.close();if(!result)throw std::runtime_error("PCAP close failed");
    double elapsed=std::chrono::duration<double>(std::chrono::steady_clock::now()-begin).count();
    std::ofstream json(o.json,std::ios::trunc);if(!json)throw std::runtime_error("Cannot create report");
    auto total=capture.packets.size();
    json<<std::setprecision(12)<<"{\n  \"schema_version\": 1,\n  \"total_packets\": "<<total
        <<",\n  \"total_bytes\": "<<capture.bytes<<",\n  \"forwarded\": "<<total-drop
        <<",\n  \"dropped\": "<<drop<<",\n  \"tcp_packets\": "<<tcp<<",\n  \"udp_packets\": "<<udp
        <<",\n  \"elapsed_seconds\": "<<elapsed<<",\n  \"packets_per_second\": "<<(elapsed>0?total/elapsed:0)
        <<",\n  \"load_balancers\": ";array_json(json,lb_counts);json<<",\n  \"workers\": ";array_json(json,fp_counts);
    json<<",\n  \"applications\": {";bool first=true;for(auto& x:apps){if(!first)json<<",";first=false;json<<quoted(x.first)<<":"<<x.second;}
    json<<"},\n  \"domains\": {";first=true;for(auto& x:domains){if(!first)json<<",";first=false;json<<quoted(x.first)<<":"<<quoted(x.second);}
    json<<"}\n}\n";json.close();if(!json)throw std::runtime_error("Report write failed");
    std::cout<<"NetScope Independent | packets="<<total<<" forwarded="<<total-drop<<" dropped="<<drop<<" workers="<<workers<<" elapsed="<<elapsed<<"s\n";
    return 0;
}
int main(int argc,char** argv){try{return run(options(argc,argv));}catch(const std::exception& error){std::cerr<<"NetScope error: "<<error.what()<<"\n";return 1;}}
