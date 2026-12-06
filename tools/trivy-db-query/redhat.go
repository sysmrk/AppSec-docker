package main

import (
 "encoding/json"
 "fmt"
 "regexp"
 "strconv"
 "strings"
 bolt "go.etcd.io/bbolt"
)

var rhContextKey=regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.+:-]{0,255}$")

type redHatMapping struct {
 Kind string `json:"kind"`
 Key string `json:"key"`
 Present bool `json:"present"`
 Indices []int `json:"indices"`
}

func contextKeys(value string) ([]string,error) {
 if value=="" {return []string{},nil}
 keys:=strings.Split(value,",")
 if len(keys)>2000 {return nil,fmt.Errorf("too many context keys")}
 seen:=map[string]bool{}
 out:=[]string{}
 for _,key:=range keys {
  if !rhContextKey.MatchString(key) {return nil,fmt.Errorf("invalid Red Hat context key")}
  if !seen[key] {seen[key]=true;out=append(out,key)}
 }
 return out,nil
}

func redHatMappings(tx *bolt.Tx,repos,nvrs []string) ([]redHatMapping,error) {
 root:=tx.Bucket([]byte("Red Hat CPE"))
 if root==nil {return nil,fmt.Errorf("Red Hat CPE mapping unavailable")}
 cpes:=root.Bucket([]byte("cpe"))
 if cpes==nil {return nil,fmt.Errorf("Red Hat CPE index unavailable")}
 out:=[]redHatMapping{}
 for _,item:=range []struct{kind string;keys []string}{{"repository",repos},{"nvr",nvrs}} {
  b:=root.Bucket([]byte(item.kind))
  if b==nil {return nil,fmt.Errorf("Red Hat %s mapping unavailable",item.kind)}
  for _,key:=range item.keys {
   m:=redHatMapping{Kind:item.kind,Key:key,Indices:[]int{}}
   v:=b.Get([]byte(key))
   if v!=nil {
    m.Present=true
    if err:=json.Unmarshal(v,&m.Indices);err!=nil||m.Indices==nil {return nil,fmt.Errorf("invalid Red Hat mapping")}
    for _,idx:=range m.Indices {
     var name string
     if idx<0||json.Unmarshal(cpes.Get([]byte(strconv.Itoa(idx))),&name)!=nil||name=="" {return nil,fmt.Errorf("unknown Red Hat CPE index")}
    }
   }
   out=append(out,m)
  }
 }
 return out,nil
}
