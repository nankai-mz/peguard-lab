$ErrorActionPreference='Stop'
$base='results/ember-20261217'
$out="$base/external-v1"
$seen=[Collections.Generic.HashSet[string]]::new([string[]](Get-Content "$base/exclude-sha256.txt"))
$prior=Get-ChildItem "$base/holdout-prep/*-candidates.local.csv" | Import-Csv
if($prior.Count -ne 650){throw 'prior inventory'}
$rows=foreach($row in $prior){
 $null=$seen.Add($row.sha256)
 $row
}
foreach($dir in 'System32','SysWOW64'){
 $pool=Get-ChildItem -LiteralPath "$env:windir/$dir" -File | Where-Object {$_.Extension -in '.dll','.exe' -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Length -le 64MB} | Sort-Object Name
 foreach($f in ($pool | Get-Random -SetSeed 20261217 -Count 1200)){
  try{$h=(Get-FileHash -LiteralPath $f.FullName).Hash.ToLowerInvariant()}catch{continue}
  if($seen.Add($h)){$rows+= [pscustomobject]@{path=$f.FullName;sha256=$h;sample_id="NEW-$($h.Substring(0,16))"}}
 }
}
$rows | ForEach-Object -Parallel {
 $ErrorActionPreference='Stop'
 $r=$_; $p=$r.path
 $x=[ordered]@{path=$p;sha256=$r.sha256;origin=if($r.sample_id -like 'NEW-*'){'added'}else{'prior'};review='error';machine=0;product='';publisher='';signature='';certificate='';size=0}
 try{
  $f=Get-Item -LiteralPath $p
  $x.size=$f.Length
  $s=Get-AuthenticodeSignature -LiteralPath $p
  $x.publisher=$s.SignerCertificate.Subject
  $x.product=$f.VersionInfo.ProductName
  $x.signature=[string]$s.SignatureType
  $x.certificate=$s.SignerCertificate.Thumbprint
  $br=[IO.BinaryReader]::new([IO.File]::OpenRead($p))
  try{
   if($br.ReadUInt16() -ne 23117){throw 'MZ'}
   $br.BaseStream.Position=60
   $br.BaseStream.Position=$br.ReadUInt32()
   if($br.ReadUInt32() -ne 17744){throw 'PE'}
   $x.machine=$br.ReadUInt16()
  }finally{$br.Dispose()}
  $x.review=if((Get-FileHash -LiteralPath $p).Hash -ne $r.sha256){'changed'}
  elseif($s.Status -ne 'Valid' -or ($r.thumbprint -and $r.thumbprint -ne $x.certificate)){'signature_check'}
  elseif($x.machine -notin 332,34404 -or !$x.product -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){'metadata_check'}
  elseif($x.signature -eq 'Catalog' -and $x.publisher -match 'CN=Microsoft Windows,' -and $f.DirectoryName -in "$env:windir\System32","$env:windir\SysWOW64"){'windows_catalog'}
  else{'pending_source'}
 }catch{$x.review='error'}
 [pscustomobject]$x
} -ThrottleLimit 6 | Export-Csv "$out/review2.local.csv" -NoTypeInformation
Import-Csv "$out/review2.local.csv" | Group-Object origin,review | Select-Object Name,Count


