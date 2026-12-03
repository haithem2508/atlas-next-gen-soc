import fitz  # PyMuPDF
import re
from typing import List, Dict
from dataclasses import dataclass


@dataclass
class PDFChunk:
    """Data class for PDF chunks"""
    text: str
    chunk_index: int
    page_num: int
    context_type: str  # 'header', 'subheader', 'table', 'paragraph', 'mixed'
    source_header: str = ""
    source_subheader: str = ""


class PDFStructureDetector:
    """Detect PDF structure: headers, subheaders, tables, paragraphs"""
    
    def __init__(self):
        self.header_pattern = re.compile(r'^[A-Z][A-Z\s]{2,}$')
        self.subheader_pattern = re.compile(r'^[A-Z][A-Za-z\s]{2,}[.:!?]?$')
    
    def detect_header(self, text: str) -> bool:
        """Detect if text is a header (all caps, short)"""
        if len(text) < 50 and text.isupper():
            return True
        return False
    
    def detect_subheader(self, text: str) -> bool:
        """Detect if text is a subheader"""
        if 10 < len(text) < 100 and text[0].isupper():
            if text.endswith(('.', ':', '?', '!')) or re.match(r'^\d+\.', text):
                return True
        return False
    
    def detect_table(self, lines: List[str]) -> bool:
        """Detect if text block is a table"""
        if len(lines) < 2:
            return False
        
        pipe_count = sum(1 for line in lines if '|' in line)
        tab_count = sum(1 for line in lines if '\t' in line)
        
        return pipe_count > len(lines) / 2 or tab_count > len(lines) / 2
    
    def get_context_type(self, text: str, lines: List[str]) -> str:
        """Determine the type of content"""
        if self.detect_header(text):
            return 'header'
        elif self.detect_subheader(text):
            return 'subheader'
        elif self.detect_table(lines):
            return 'table'
        else:
            return 'paragraph'


class PDFExtractor:
    """Extract text from PDF with structure awareness"""
    
    def __init__(self):
        self.detector = PDFStructureDetector()
        self.current_header = ""
        self.current_subheader = ""
    
    def extract_text_with_structure(self, pdf_path: str) -> List[Dict]:
        """Extract text maintaining document structure"""
        doc = fitz.open(pdf_path)
        blocks = []
        
        for page_num, page in enumerate(doc):
            text_dict = page.get_text("dict")
            
            for block in text_dict["blocks"]:
                if block["type"] == 0:
                    text = block["lines"][0]["spans"][0]["text"] if block["lines"] else ""
                    
                    if not text.strip():
                        continue
                    
                    if self.detector.detect_header(text):
                        self.current_header = text
                        self.current_subheader = ""
                    elif self.detector.detect_subheader(text):
                        self.current_subheader = text
                    
                    blocks.append({
                        'text': text,
                        'page': page_num,
                        'header': self.current_header,
                        'subheader': self.current_subheader,
                        'type': self.detector.get_context_type(text, text.split('\n'))
                    })
        
        return blocks


class ContextAwareChunker:
    """Chunk text while preserving context and structure"""
    
    def __init__(self, chunk_size: int = 500, overlap: int = 50):
        self.chunk_size = chunk_size
        self.overlap = overlap
        self.detector = PDFStructureDetector()
    
    def chunk_by_context(self, blocks: List[Dict]) -> List[PDFChunk]:
        """Chunk text blocks by context"""
        chunks = []
        chunk_index = 0
        current_chunk = ""
        current_header = ""
        current_subheader = ""
        current_page = 0
        current_type = "paragraph"
        
        for block in blocks:
            text = block['text'].strip()
            if not text:
                continue
            
            current_header = block.get('header', current_header)
            current_subheader = block.get('subheader', current_subheader)
            current_page = block.get('page', 0)
            current_type = block.get('type', 'paragraph')
            
            if current_type in ['header', 'subheader']:
                if current_chunk.strip():
                    chunks.append(PDFChunk(
                        text=current_chunk.strip(),
                        chunk_index=chunk_index,
                        page_num=current_page,
                        context_type=current_type,
                        source_header=current_header,
                        source_subheader=current_subheader
                    ))
                    chunk_index += 1
                
                chunks.append(PDFChunk(
                    text=text,
                    chunk_index=chunk_index,
                    page_num=current_page,
                    context_type=current_type,
                    source_header=current_header,
                    source_subheader=current_subheader
                ))
                chunk_index += 1
                current_chunk = ""
            
            elif len(current_chunk) + len(text) < self.chunk_size:
                current_chunk += " " + text if current_chunk else text
            
            else:
                if current_chunk.strip():
                    chunks.append(PDFChunk(
                        text=current_chunk.strip(),
                        chunk_index=chunk_index,
                        page_num=current_page,
                        context_type=current_type,
                        source_header=current_header,
                        source_subheader=current_subheader
                    ))
                    chunk_index += 1
                
                overlap_text = " ".join(current_chunk.split()[-int(self.overlap/10):])
                current_chunk = overlap_text + " " + text
        
        if current_chunk.strip():
            chunks.append(PDFChunk(
                text=current_chunk.strip(),
                chunk_index=chunk_index,
                page_num=current_page,
                context_type=current_type,
                source_header=current_header,
                source_subheader=current_subheader
            ))
        
        return chunks


class PDFProcessor:
    """Main processor combining extraction and chunking"""
    
    def __init__(self, chunk_size: int = 500, overlap: int = 50):
        self.extractor = PDFExtractor()
        self.chunker = ContextAwareChunker(chunk_size, overlap)
    
    def process(self, pdf_path: str) -> List[PDFChunk]:
        """Process PDF from extraction to chunking"""
        print(f"📖 Extracting structure from: {pdf_path}")
        blocks = self.extractor.extract_text_with_structure(pdf_path)
        print(f"✅ Extracted {len(blocks)} text blocks")
        
        print(f"✂️ Chunking by context...")
        chunks = self.chunker.chunk_by_context(blocks)
        print(f"✅ Created {len(chunks)} context-aware chunks")
        
        return chunks